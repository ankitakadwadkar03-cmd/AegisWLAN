"""On-demand targeted AWID3 intrusion analysis for an individually selected Wi-Fi network.

This module coordinates:
1. Scan freshness validation and atomic BSSID/Channel extraction.
2. Persistent OS-level cross-process adapter locking without lock deletion.
3. Lock acquisition before job acceptance (HTTP 409 if locked).
4. Strict adapter selection from read_adapter_status() (no wlan0 fallback).
5. Verification of scanner stop, monitor mode, and channel tuning.
6. Safe monitor-mode lifecycle with persisted cleanup status and error reporting.
7. Serialized crash recovery under adapter lock.
8. Strict 802.11 frame attribution.
9. Packet sufficiency enforcement (<15 packets -> INSUFFICIENT_DATA).
10. Single-window canonical 31-feature AWID3 Random Forest inference.
"""

from __future__ import annotations

import csv
import datetime
import json
import math
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import asdict
from pathlib import Path
from typing import Any

from scapy.layers.dot11 import Dot11
from scapy.sendrecv import sniff

BACKEND_DIR = Path(__file__).resolve().parent.parent
SCANNER_DIR = BACKEND_DIR / "scanner"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

from data.incident_store import (
    create_targeted_analysis_job,
    get_active_targeted_analysis_job,
    get_stale_targeted_analysis_jobs,
    get_targeted_analysis_job,
    update_targeted_analysis_job,
)
from ml.inference_service import V3InferenceService
from ml.v3_feature_schema import V3_FEATURE_COUNT, V3_FEATURE_NAMES
from packet_capture.capture_service import read_capture_status
from packet_capture.packet_analyzer import PacketAnalyzer, is_frame_for_bssid
from scanner.adapter_manager import read_adapter_status
from scanner.scanner_service import read_scanner_status, start_scanner, stop_scanner
from scanner.wifi_scanner import enable_monitor_mode, restore_managed_mode, set_channel


AWID3_WINDOW_SECONDS = 5.0
DEFAULT_MIN_PACKET_THRESHOLD = 15
DEFAULT_ANALYSIS_DURATION = 10.0
MAX_ANALYSIS_DURATION = 300.0
DEFAULT_SCANNER_VERIFY_TIMEOUT = 5.0
DEFAULT_SCANNER_POLL_INTERVAL = 0.25
MAX_SCAN_AGE_SECONDS = 180.0
BSSID_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")

SCAN_RESULTS_CSV = (
    BACKEND_DIR
    / "data"
    / "scan_results"
    / "wifi_scan_results.csv"
)

LOCK_FILE = (
    BACKEND_DIR
    / "data"
    / "adapter_operation.lock"
)


class AdapterProcessLock:
    """Advisory cross-process non-blocking file lock for wireless adapter operations.

    The lock file is persistent and NEVER unlinked. Both Windows (msvcrt) and
    Linux (fcntl) lock byte 0 or the file descriptor. Deleting the lock file is
    strictly prohibited because concurrent processes could create different inodes.
    """

    def __init__(self, lock_path: Path | None = None) -> None:
        self.lock_path = lock_path or LOCK_FILE
        self._file: Any = None
        self._is_locked: bool = False

    def acquire(self) -> bool:
        if self._is_locked:
            return True

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            # Open persistent lock file without truncating
            self._file = open(self.lock_path, "a+b")
            # Ensure at least 1 byte exists for Windows msvcrt locking
            self._file.seek(0, 2)
            if self._file.tell() == 0:
                self._file.write(b" ")
                self._file.flush()

            self._file.seek(0)
            if sys.platform == "win32":
                import msvcrt

                # Non-blocking lock of byte 0
                msvcrt.locking(self._file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

            self._is_locked = True
            return True
        except (BlockingIOError, PermissionError, OSError):
            if self._file:
                try:
                    self._file.close()
                except Exception:
                    pass
                self._file = None
            self._is_locked = False
            return False

    def release(self) -> None:
        if not self._is_locked or not self._file:
            return

        try:
            self._file.seek(0)
            if sys.platform == "win32":
                import msvcrt

                msvcrt.locking(self._file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._file.fileno(), fcntl.LOCK_UN)
        except Exception:
            pass

        try:
            self._file.close()
        except Exception:
            pass
        self._file = None
        self._is_locked = False
        # CRITICAL: NEVER unlink self.lock_path! The lock file is persistent.

    def __enter__(self) -> AdapterProcessLock:
        if not self.acquire():
            raise RuntimeError("Could not acquire adapter process lock.")
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.release()


def _resolve_base_managed_interface(
    mon_interface: str, interfaces: list[dict[str, Any]]
) -> tuple[str | None, str | None]:
    """Resolve an existing monitor VIF to its verified physical/base managed interface.

    Returns (base_name, None) on success, or (None, error_message) on failure.
    """
    m = re.match(r"^(.+?)mon\d*$", mon_interface)
    if not m:
        return None, (
            f"Interface '{mon_interface}' is in monitor mode and does not follow the standard "
            f"virtual monitor naming pattern (e.g. '<base>mon'); cannot safely resolve to a "
            f"verified managed physical interface."
        )

    base_candidate = m.group(1)
    base_matches = [
        i for i in interfaces
        if isinstance(i, dict)
        and i.get("name") == base_candidate
        and i.get("name") != mon_interface
    ]

    if not base_matches:
        return None, (
            f"Interface '{mon_interface}' is in monitor mode, but its underlying physical adapter "
            f"'{base_candidate}' was not detected in system interfaces; cannot guarantee safe lifecycle restoration."
        )

    if len(base_matches) > 1:
        return None, (
            f"Ambiguous physical adapter resolution for monitor interface '{mon_interface}': "
            f"multiple interfaces match '{base_candidate}'."
        )

    base_iface = base_matches[0]
    base_mode = base_iface.get("mode")
    if base_mode != "managed":
        return None, (
            f"Underlying physical adapter '{base_candidate}' for monitor interface '{mon_interface}' "
            f"is in mode '{base_mode}' (expected 'managed'); cannot guarantee safe lifecycle restoration."
        )

    return base_candidate, None


def is_derived_monitor_vif(orig: str, candidate: str | None) -> bool:
    """Return True if candidate is a derived monitor interface for orig.

    Strictly matches '{orig}mon' or '{orig}mon<digits>' (e.g. 'wlan0mon', 'wlan0mon0').
    Rejects unrelated interfaces sharing a prefix, such as 'wlan01mon' or 'wlan0_other'.
    """
    if not orig or not candidate:
        return False
    orig_clean = orig.strip()
    candidate_clean = candidate.strip()
    pattern = rf"^{re.escape(orig_clean)}mon\d*$"
    return bool(re.match(pattern, candidate_clean))


def is_matching_scanner_interface(expected_orig: str, actual_scanner: str | None) -> bool:
    """Return True if actual_scanner matches expected_orig or is its derived monitor VIF."""
    if not expected_orig or not actual_scanner:
        return False
    expected = expected_orig.strip()
    actual = actual_scanner.strip()
    return actual == expected or is_derived_monitor_vif(expected, actual)


def select_valid_adapter(requested_interface: str | None = None) -> tuple[str | None, str | None]:
    """Validate requested or auto-select an available wireless adapter.

    Enforces that:
    - Status dictionary is valid, available, and state is 'ready'
    - Interfaces list is a valid non-empty list
    - Resolves pre-existing monitor VIFs to their verified underlying managed physical adapter
    - Ensures job records the original physical managed interface
    - Rejects 'unknown' mode explicitly
    - Rejects ambiguous selection when multiple candidates exist
    """
    try:
        status = read_adapter_status()
    except Exception as exc:
        return None, f"Failed to read wireless adapter status: {exc}"

    if not isinstance(status, dict) or status.get("available") is not True or status.get("state") != "ready":
        msg = status.get("message") if isinstance(status, dict) else None
        return None, msg or "Wireless adapter is not available or not ready."

    interfaces = status.get("interfaces")
    if not isinstance(interfaces, list) or not interfaces:
        return None, "No wireless interfaces detected by system."

    suitable_modes = {"managed", "monitor"}

    if requested_interface:
        matches = [
            i for i in interfaces
            if isinstance(i, dict) and i.get("name") == requested_interface
        ]
        if not matches:
            return None, f"Requested interface '{requested_interface}' was not found among available wireless interfaces."
        if len(matches) > 1:
            return None, f"Ambiguous interface selection: multiple wireless interfaces found matching '{requested_interface}'."

        match = matches[0]
        mode = match.get("mode")

        if mode == "unknown":
            return None, (
                f"Requested interface '{requested_interface}' has mode 'unknown'; "
                "cannot establish monitor-mode capability."
            )

        if mode not in suitable_modes:
            return None, (
                f"Requested interface '{requested_interface}' is in mode '{mode}', "
                f"which is not suitable for monitor-mode transition. Expected 'managed' (or restorable 'monitor')."
            )

        if mode == "monitor":
            resolved_base, resolve_err = _resolve_base_managed_interface(requested_interface, interfaces)
            if resolve_err or not resolved_base:
                return None, resolve_err
            return resolved_base, None

        return requested_interface, None

    # Auto-selection: collect unique verified physical managed adapter candidates
    resolved_candidates: set[str] = set()
    has_unknown = False

    for i in interfaces:
        if isinstance(i, dict):
            name = i.get("name")
            mode = i.get("mode")
            if not name:
                continue
            if mode == "unknown":
                has_unknown = True
            elif mode == "managed":
                resolved_candidates.add(name)
            elif mode == "monitor":
                base_name, _ = _resolve_base_managed_interface(name, interfaces)
                if base_name:
                    resolved_candidates.add(base_name)

    if not resolved_candidates:
        if has_unknown:
            return None, "Wireless interface detected with mode 'unknown'; cannot establish monitor-mode capability."
        return None, "No valid monitor-capable wireless adapter found."

    if len(resolved_candidates) > 1:
        candidate_names = sorted(resolved_candidates)
        return None, (
            f"Multiple monitor-capable wireless interfaces detected ({', '.join(candidate_names)}); "
            "please specify which interface to analyze."
        )

    selected_name = next(iter(resolved_candidates))
    return selected_name, None


def verify_scanner_running_on_interface(
    expected_orig_interface: str,
    timeout_seconds: float = DEFAULT_SCANNER_VERIFY_TIMEOUT,
    poll_interval: float = DEFAULT_SCANNER_POLL_INTERVAL,
) -> tuple[bool, str | None]:
    """Verify that the scanner is running and operating on the expected interface or its monitor vif.

    Polls read_scanner_status() for up to timeout_seconds with poll_interval sleep.
    Stops immediately when verification succeeds or when an unexpected interface is detected.
    Returns (True, None) on successful verification, or (False, error_message) on failure/timeout.
    """
    if not isinstance(expected_orig_interface, str) or not expected_orig_interface.strip():
        return False, "Cannot verify scanner resumption: expected interface identity is missing."

    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0.0
    ):
        return False, (
            f"Invalid timeout_seconds: {timeout_seconds!r}. "
            "Must be a finite positive number."
        )

    if (
        isinstance(poll_interval, bool)
        or not isinstance(poll_interval, (int, float))
        or not math.isfinite(poll_interval)
        or poll_interval <= 0.0
    ):
        return False, (
            f"Invalid poll_interval: {poll_interval!r}. "
            "Must be a finite positive number."
        )

    expected = expected_orig_interface.strip()
    start_time = time.monotonic()
    last_state = "unknown"
    last_error = "Scanner status could not be established."

    while True:
        try:
            scanner_status = read_scanner_status()
        except Exception as exc:
            last_state = "unknown"
            last_error = f"Scanner status inspection exception: {exc}"
        else:
            if not isinstance(scanner_status, dict):
                last_state = "unknown"
                last_error = (
                    f"Invalid scanner status format (expected dictionary, "
                    f"got {type(scanner_status).__name__})"
                )
            else:
                running = scanner_status.get("running")
                if running is True:
                    actual_iface = scanner_status.get("interface")
                    if not actual_iface:
                        progress = scanner_status.get("progress")
                        if isinstance(progress, dict):
                            actual_iface = progress.get("interface")

                    if actual_iface:
                        actual = str(actual_iface).strip()
                        if is_matching_scanner_interface(expected, actual):
                            return True, None
                        return False, (
                            f"Scanner resumed running on unexpected interface '{actual}' "
                            f"(expected '{expected}' or derived monitor vif)."
                        )

                    # Running is True, but interface is missing from status payload
                    last_state = "running_missing_iface"
                    last_error = "Scanner is running but active interface is missing from status"
                elif running is False:
                    last_state = "stopped"
                    last_error = "Scanner is stopped"
                else:
                    last_state = "unknown"
                    last_error = (
                        f"Invalid running indicator in scanner status: {running!r} "
                        "(expected boolean True or False)"
                    )

        elapsed = time.monotonic() - start_time
        if elapsed >= timeout_seconds:
            break

        remaining = timeout_seconds - elapsed
        time.sleep(min(poll_interval, max(0.0, remaining)))

    if last_state == "running_missing_iface":
        return False, (
            f"Scanner resumed running, but active scanning interface could not be verified "
            f"from scanner status within {timeout_seconds:.1f}s timeout (expected '{expected}' or monitor vif)."
        )

    if last_state == "stopped":
        return False, (
            f"Scanner was started but did not enter running state on '{expected}' "
            f"within {timeout_seconds:.1f}s timeout."
        )

    return False, (
        f"Scanner status could not be verified within {timeout_seconds:.1f}s timeout ({last_error})."
    )


def verify_monitor_channel(interface: str, expected_channel: int) -> bool:
    """Verify that the monitor interface is operating on expected_channel via iw dev."""
    # Attempt 1: check via `iw dev <interface> info`
    try:
        res = subprocess.run(
            ["iw", "dev", interface, "info"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                line = line.strip()
                if line.startswith("channel "):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        if int(parts[1]) == expected_channel:
                            return True
    except Exception:
        pass

    # Attempt 2: check read_adapter_status()
    try:
        status = read_adapter_status()
        interfaces = status.get("interfaces", [])
        if isinstance(interfaces, list):
            for i in interfaces:
                if isinstance(i, dict) and i.get("name") == interface:
                    if i.get("channel") == expected_channel:
                        return True
    except Exception:
        pass

    return False


def get_network_from_fresh_scan(
    bssid: str,
    max_age_seconds: float = MAX_SCAN_AGE_SECONDS,
    csv_path: Path | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Find BSSID in recent Wi-Fi scan results and atomically extract BSSID, SSID, and Channel.

    Ensures the CSV snapshot used for BSSID/channel extraction is the same snapshot
    whose freshness was validated. Detects concurrent modifications during read and
    retries safely or rejects if consistency cannot be established.

    Returns (network_dict, None) on success, or (None, error_message) on failure.
    """
    path = csv_path or SCAN_RESULTS_CSV

    if not path.exists():
        return None, "No network scan results found. Please perform a Wi-Fi scan first."

    clean_target = bssid.strip().upper()
    max_retries = 3

    for attempt in range(max_retries):
        try:
            stat_before = path.stat()
        except OSError as exc:
            return None, f"Could not inspect scan results timestamp: {exc}"

        age_before = time.time() - stat_before.st_mtime
        if age_before > max_age_seconds:
            return (
                None,
                f"Scan results are stale ({int(age_before)}s old > {int(max_age_seconds)}s limit). "
                "Please run a fresh Wi-Fi scan before analyzing this network.",
            )

        try:
            with path.open("r", encoding="utf-8", newline="") as f:
                content = f.read()
            stat_after = path.stat()
        except OSError as exc:
            return None, f"Error reading scan results: {exc}"

        # Detect modification during read
        mtime_changed = stat_before.st_mtime != stat_after.st_mtime
        size_changed = stat_before.st_size != stat_after.st_size
        ino_before = getattr(stat_before, "st_ino", None)
        ino_after = getattr(stat_after, "st_ino", None)
        inode_changed = (ino_before is not None and ino_after is not None and ino_before != ino_after)

        if mtime_changed or size_changed or inode_changed:
            if attempt < max_retries - 1:
                time.sleep(0.05)
                continue
            return (
                None,
                "Scan results CSV was modified during read; snapshot consistency check failed. Please retry.",
            )

        age_after = time.time() - stat_after.st_mtime
        if age_after > max_age_seconds:
            return (
                None,
                f"Scan results became stale during reading ({int(age_after)}s old > {int(max_age_seconds)}s limit). "
                "Please run a fresh Wi-Fi scan before analyzing this network.",
            )

        try:
            reader = csv.DictReader(content.splitlines())
            for row in reader:
                row_bssid = (row.get("BSSID") or "").strip().upper()
                if row_bssid == clean_target:
                    raw_channel = (row.get("Channel") or "").strip()
                    try:
                        channel = int(raw_channel)
                    except (ValueError, TypeError):
                        return (
                            None,
                            f"Target network {bssid} has invalid channel: {raw_channel!r}.",
                        )

                    return (
                        {
                            "bssid": clean_target,
                            "ssid": (row.get("SSID") or "").strip() or "Hidden Network",
                            "channel": channel,
                            "frequency": (row.get("Frequency") or "").strip(),
                            "signal": (row.get("Signal") or "").strip(),
                            "encryption": (row.get("Encryption") or "").strip(),
                        },
                        None,
                    )
        except Exception as exc:
            return None, f"Error parsing scan results: {exc}"

        return None, f"Target BSSID {bssid} was not found in the most recent scan."

    return None, "Unable to obtain consistent scan results snapshot. Please retry."


def _is_persisted_scanner_was_running(job: dict[str, Any]) -> bool:
    """Safely validate whether scanner_was_running was explicitly recorded as True or SQLite integer 1."""
    val = job.get("scanner_was_running")
    return val is True or (type(val) is int and val == 1)


def recover_stale_jobs(timeout_seconds: float = 60.0) -> list[dict[str, Any]]:
    """Inspect and recover any jobs left in active state after worker crash.

    Acquires the adapter-operation lock before manipulating interfaces or services.
    Rechecks job state and ownership under the lock.
    Restricts recovery exclusively to the adapters recorded in stale jobs.
    """
    # 1. Acquire adapter operation lock (non-blocking)
    lock = AdapterProcessLock()
    if not lock.acquire():
        # Another worker or recovery is currently holding the lock.
        # Do not interfere with an active worker!
        return []

    try:
        # 2. Recheck stale jobs under the lock
        stale_jobs = get_stale_targeted_analysis_jobs(timeout_seconds=timeout_seconds)
        if not stale_jobs:
            return []

        # 3. Identify ONLY the adapters affected by these stale jobs
        affected_original_interfaces: set[str] = set()
        affected_monitor_interfaces: set[str] = set()
        jobs_with_missing_interface: set[str] = set()

        for job in stale_jobs:
            orig = job.get("interface")
            if orig:
                affected_original_interfaces.add(orig)
            else:
                jobs_with_missing_interface.add(job["analysis_id"])

            mon = job.get("monitor_interface")
            if mon:
                affected_monitor_interfaces.add(mon)
            elif orig:
                affected_monitor_interfaces.add(f"{orig}mon")

        restoration_error: str | None = None
        managed_mode_verified = False

        if not affected_original_interfaces:
            # Stale jobs have no interface recorded; hardware state cannot be established!
            restoration_error = (
                "Stale job(s) lack recorded original interface identity; "
                "hardware state cannot be established or verified safely."
            )
        else:
            # 4. Inspect actual interface state and restore ONLY affected interfaces
            mon_ifaces_to_restore: list[str] = []
            try:
                adapter_status = read_adapter_status()
                if not isinstance(adapter_status, dict) or adapter_status.get("available") is not True or adapter_status.get("state") != "ready":
                    msg = adapter_status.get("message") if isinstance(adapter_status, dict) else "Invalid adapter status format"
                    restoration_error = f"Initial adapter inspection unavailable: {msg}"
                else:
                    interfaces = adapter_status.get("interfaces")
                    if not isinstance(interfaces, list):
                        restoration_error = "Initial adapter inspection returned invalid interfaces list."
                    else:
                        for iface in interfaces:
                            if isinstance(iface, dict):
                                mode = iface.get("mode")
                                name = iface.get("name", "")
                                is_affected = (
                                    name in affected_monitor_interfaces
                                    or name in affected_original_interfaces
                                    or any(is_derived_monitor_vif(orig, name) for orig in affected_original_interfaces)
                                )
                                if is_affected and mode == "monitor":
                                    mon_ifaces_to_restore.append(name)
            except Exception as exc:
                restoration_error = f"Initial adapter inspection error during recovery: {exc}"

            if restoration_error is None:
                for mon_name in mon_ifaces_to_restore:
                    orig_match = next(
                        (orig for orig in affected_original_interfaces if is_derived_monitor_vif(orig, mon_name) or orig == mon_name),
                        None,
                    )
                    try:
                        restore_managed_mode(mon_name, original_interface=orig_match)
                    except Exception as exc:
                        restoration_error = f"Failed to restore {mon_name}: {exc}"
                        print(f"Crash recovery warning: {restoration_error}", file=sys.stderr)

                # 5. Verify the affected adapter's managed state before proceeding
                try:
                    adapter_status_after = read_adapter_status()
                    if not isinstance(adapter_status_after, dict) or adapter_status_after.get("available") is not True or adapter_status_after.get("state") != "ready":
                        msg = adapter_status_after.get("message") if isinstance(adapter_status_after, dict) else "Invalid adapter status format"
                        restoration_error = restoration_error or f"Adapter state unavailable or not ready ({msg})"
                    else:
                        after_ifaces = adapter_status_after.get("interfaces")
                        if not isinstance(after_ifaces, list):
                            restoration_error = restoration_error or "Post-restoration adapter inspection returned invalid interfaces list."
                        else:
                            # Verify that every affected original interface is present and in managed mode
                            all_orig_managed = True
                            for orig in affected_original_interfaces:
                                orig_item = next((i for i in after_ifaces if isinstance(i, dict) and i.get("name") == orig), None)
                                if not orig_item or orig_item.get("mode") != "managed":
                                    all_orig_managed = False
                                    current_mode = orig_item.get("mode") if orig_item else "missing"
                                    restoration_error = restoration_error or (
                                        f"Affected interface '{orig}' is not in managed mode (current: {current_mode})."
                                    )
                                    break

                            still_in_monitor = any(
                                isinstance(i, dict)
                                and i.get("mode") == "monitor"
                                and (
                                    i.get("name") in affected_monitor_interfaces
                                    or i.get("name") in affected_original_interfaces
                                    or any(is_derived_monitor_vif(orig, i.get("name", "")) for orig in affected_original_interfaces)
                                )
                                for i in after_ifaces
                            )
                            if still_in_monitor:
                                restoration_error = restoration_error or "Affected monitor interface remains active after restore."

                            managed_mode_verified = (restoration_error is None) and all_orig_managed and not still_in_monitor
                except Exception as exc:
                    restoration_error = restoration_error or f"Post-restoration adapter verification error during recovery: {exc}"

        # 6. Restore the scanner on the recorded original interface
        scanner_jobs = [j for j in stale_jobs if _is_persisted_scanner_was_running(j)]
        scanner_interfaces = {
            j.get("interface") for j in scanner_jobs
            if j.get("interface")
        }
        scanner_error: str | None = None
        conflicting_scanner_msg: str | None = None

        if len(scanner_interfaces) > 1:
            # Single scanner service cannot run on multiple interfaces simultaneously.
            conflicting_scanner_msg = (
                f"Conflicting multi-interface scanner restart requested across interfaces "
                f"({', '.join(sorted(scanner_interfaces))}); scanner was not restarted to prevent misconfiguration."
            )
            scanner_error = conflicting_scanner_msg
        elif len(scanner_interfaces) == 1:
            target_scanner_iface = next(iter(scanner_interfaces))
            if not managed_mode_verified or bool(jobs_with_missing_interface):
                scanner_error = (
                    "Scanner not restarted because managed mode restoration could not be verified "
                    "or adapter identity was missing."
                )
            else:
                # Read scanner status exactly once
                scanner_status: Any = None
                read_exc: Exception | None = None
                try:
                    scanner_status = read_scanner_status()
                except Exception as exc:
                    read_exc = exc

                if read_exc is not None:
                    scanner_error = f"Scanner status inspection exception on {target_scanner_iface}: {read_exc}"
                elif not isinstance(scanner_status, dict):
                    scanner_error = (
                        f"Invalid scanner status format on {target_scanner_iface}: "
                        f"expected dictionary, got {type(scanner_status).__name__}."
                    )
                else:
                    running = scanner_status.get("running")
                    if running is True:
                        # Scanner already running: verify expected interface; do NOT start duplicate scanner
                        try:
                            scan_ok, scan_err = verify_scanner_running_on_interface(target_scanner_iface)
                            if not scan_ok:
                                scanner_error = scan_err or (
                                    f"Scanner running on unexpected interface (expected {target_scanner_iface})."
                                )
                        except Exception as exc:
                            scanner_error = f"Scanner verification exception on {target_scanner_iface}: {exc}"
                    elif running is False:
                        # Scanner explicitly confirmed stopped: restart once and verify
                        try:
                            start_res, start_code = start_scanner(interface=target_scanner_iface)
                            if start_code != 202 and not (isinstance(start_res, dict) and start_res.get("ok")):
                                err_msg = start_res.get("message") if isinstance(start_res, dict) else None
                                scanner_error = err_msg or f"Failed to restart scanner on {target_scanner_iface} (code {start_code})."
                            else:
                                scan_ok, scan_err = verify_scanner_running_on_interface(target_scanner_iface)
                                if not scan_ok:
                                    scanner_error = scan_err or (
                                        f"Scanner resumed on unexpected interface (expected {target_scanner_iface})."
                                    )
                        except Exception as exc:
                            scanner_error = f"Scanner restart error on {target_scanner_iface}: {exc}"
                    else:
                        # Ambiguous or non-boolean running state (missing key, None, 0, 1, "false", "true", etc.)
                        scanner_error = (
                            f"Ambiguous scanner running state on {target_scanner_iface}: {running!r} "
                            "(expected boolean True or False); scanner was not restarted."
                        )

        # 7. Update stale jobs with cleanup_status and cleanup_error
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        recovered = []
        for job in stale_jobs:
            analysis_id = job["analysis_id"]
            job_scanner_needed = _is_persisted_scanner_was_running(job)

            job_cleanup_errors: list[str] = []
            if restoration_error:
                job_cleanup_errors.append(restoration_error)

            if analysis_id in jobs_with_missing_interface:
                job_cleanup_status = "CLEANUP_FAILED"
                job_phase_msg = "Recovery Failed"
                job_cleanup_errors.append(
                    "Stale job lacks recorded original interface identity; "
                    "hardware state cannot be established safely."
                )
                job_error_msg = f"Analysis timed out or terminated unexpectedly; {'; '.join(job_cleanup_errors)}"
            elif conflicting_scanner_msg and job_scanner_needed:
                job_cleanup_status = "CLEANUP_FAILED"
                job_phase_msg = "Recovery Failed"
                job_cleanup_errors.append(conflicting_scanner_msg)
                job_error_msg = f"Analysis timed out and scanner could not be restarted: {conflicting_scanner_msg}"
            elif job_scanner_needed and scanner_error:
                job_cleanup_status = "CLEANUP_FAILED"
                job_phase_msg = "Recovery Failed" if not managed_mode_verified else "Terminated (Scanner Restart Failed)"
                job_cleanup_errors.append(scanner_error)
                job_error_msg = f"Analysis timed out and adapter recovery encountered errors: {'; '.join(job_cleanup_errors)}"
            elif not managed_mode_verified:
                job_cleanup_status = "CLEANUP_FAILED"
                job_phase_msg = "Recovery Failed"
                job_error_msg = f"Analysis timed out and adapter recovery encountered errors: {'; '.join(job_cleanup_errors) or 'Managed mode not verified'}"
            else:
                job_cleanup_status = "RESTORED"
                job_phase_msg = "Terminated (Stale Timeout)"
                job_error_msg = (
                    "Analysis timed out or worker process terminated unexpectedly; "
                    "adapter state was verified and restored."
                )

            job_cleanup_err_str = "; ".join(job_cleanup_errors) if job_cleanup_errors else None
            update_targeted_analysis_job(
                analysis_id,
                {
                    "status": "FAILED",
                    "phase": job_phase_msg,
                    "error_message": job_error_msg,
                    "cleanup_status": job_cleanup_status,
                    "cleanup_error": job_cleanup_err_str,
                    "completed_at": now_iso,
                },
            )
            recovered.append({
                "analysis_id": analysis_id,
                "bssid": job.get("bssid"),
                "cleanup_status": job_cleanup_status,
                "cleanup_error": job_cleanup_err_str,
            })

        return recovered

    finally:
        try:
            lock.release()
        except Exception as rel_err:
            print(f"Warning: error releasing lock in recover_stale_jobs: {rel_err}", file=sys.stderr)


def run_targeted_analysis_task(
    analysis_id: str,
    bssid: str,
    ssid: str,
    channel: int,
    interface: str,
    duration_seconds: float = DEFAULT_ANALYSIS_DURATION,
    min_packets_threshold: int = DEFAULT_MIN_PACKET_THRESHOLD,
    sniff_fn: Any = None,
    verify_channel_fn: Any = None,
    lock: AdapterProcessLock | None = None,
) -> None:
    """Background worker task executing targeted capture and AWID3 evaluation."""
    # Ensure lock ownership
    if lock is None:
        lock = AdapterProcessLock()
        if not lock.acquire():
            update_targeted_analysis_job(
                analysis_id,
                {
                    "status": "FAILED",
                    "phase": "Failed",
                    "error_message": "Could not acquire adapter lock: an adapter operation is already in progress.",
                    "completed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                },
            )
            return

    mon_iface: str | None = None
    enable_mode_error: Exception | None = None
    enable_mode_cleaned: bool = False
    mon_exc_iface: str | None = None
    scanner_was_running = False
    scanner_confirmed_stopped = False

    try:
        # Recheck global capture service conflict before adapter takeover
        capture_status = read_capture_status()
        if not isinstance(capture_status, dict):
            raise RuntimeError(
                f"Invalid packet capture status format: expected dictionary, got {type(capture_status).__name__}."
            )
        capture_running = capture_status.get("running")
        if capture_running is True:
            raise RuntimeError("Global packet capture service became active before adapter takeover.")
        if capture_running is not False:
            raise RuntimeError(
                f"Ambiguous packet capture service status: running={capture_running!r} (expected boolean True or False)."
            )

        update_targeted_analysis_job(
            analysis_id,
            {
                "status": "STARTING",
                "phase": "Checking scanner and adapter state",
                "interface": interface,
            },
        )

        # Stop Wi-Fi scanner if running, confirming response and status
        scanner_status = read_scanner_status()
        if not isinstance(scanner_status, dict):
            raise RuntimeError(
                f"Invalid Wi-Fi scanner status format: expected dictionary, got {type(scanner_status).__name__}."
            )
        initial_scanner_running = scanner_status.get("running")
        if initial_scanner_running is not True and initial_scanner_running is not False:
            raise RuntimeError(
                f"Ambiguous Wi-Fi scanner status: running={initial_scanner_running!r} (expected boolean True or False)."
            )

        scanner_was_running = initial_scanner_running
        if scanner_was_running is True:
            update_targeted_analysis_job(
                analysis_id,
                {
                    "phase": "Stopping Wi-Fi scanner",
                    "scanner_was_running": 1,
                },
            )
            stop_res, stop_code = stop_scanner()
            if stop_code != 200 or not (isinstance(stop_res, dict) and stop_res.get("ok") is True):
                err_msg = stop_res.get("message") if isinstance(stop_res, dict) else f"Invalid stop response ({type(stop_res).__name__})"
                raise RuntimeError(
                    f"Failed to stop Wi-Fi scanner: {err_msg} (code {stop_code})"
                )
            confirm_status = read_scanner_status()
            if not isinstance(confirm_status, dict):
                raise RuntimeError(
                    f"Invalid Wi-Fi scanner confirmation status format: expected dictionary, got {type(confirm_status).__name__}."
                )
            if confirm_status.get("running") is not False:
                confirm_running = confirm_status.get("running")
                raise RuntimeError(
                    f"Wi-Fi scanner confirmation unverified after stop command (running={confirm_running!r}; expected False)."
                )

            scanner_confirmed_stopped = True

        # Enable monitor mode
        update_targeted_analysis_job(
            analysis_id,
            {"phase": f"Enabling monitor mode on {interface}"},
        )
        try:
            mon_iface = enable_monitor_mode(interface)
            update_targeted_analysis_job(
                analysis_id,
                {"monitor_interface": mon_iface},
            )
        except Exception as enable_err:
            enable_mode_error = enable_err
            mon_exc_iface = getattr(enable_err, "monitor_interface", None)
            enable_mode_cleaned = bool(getattr(enable_err, "monitor_mode_cleaned", False))
            if mon_exc_iface:
                mon_iface = mon_exc_iface
                update_targeted_analysis_job(
                    analysis_id,
                    {"monitor_interface": mon_iface},
                )
            raise

        # Tune channel and verify
        update_targeted_analysis_job(
            analysis_id,
            {"phase": f"Tuning {mon_iface} to channel {channel}"},
        )
        channel_ok = set_channel(mon_iface, channel)
        if not channel_ok:
            raise RuntimeError(f"set_channel returned False for {mon_iface} on channel {channel}.")

        _verify_channel = verify_channel_fn or verify_monitor_channel
        if not _verify_channel(mon_iface, channel):
            raise RuntimeError(f"Channel verification failed: {mon_iface} could not be confirmed on channel {channel}.")

        # Capture packets
        update_targeted_analysis_job(
            analysis_id,
            {
                "status": "CAPTURING",
                "phase": f"Capturing traffic for {bssid} on channel {channel} ({duration_seconds}s)",
            },
        )

        analyzer = PacketAnalyzer()
        parsed_packets: list[dict[str, Any]] = []
        observed_counts = {
            "beacons": 0,
            "data": 0,
            "deauth": 0,
            "disassoc": 0,
            "retry": 0,
            "total": 0,
        }

        def _on_packet(pkt: Any) -> None:
            if not pkt.haslayer(Dot11):
                return
            dot11 = pkt[Dot11]
            if is_frame_for_bssid(dot11, bssid):
                fcfield = int(getattr(dot11, "FCfield", 0) or 0)
                if dot11.type == 0:
                    if dot11.subtype == 8:
                        observed_counts["beacons"] += 1
                    elif dot11.subtype == 12:
                        observed_counts["deauth"] += 1
                    elif dot11.subtype == 10:
                        observed_counts["disassoc"] += 1
                elif dot11.type == 2:
                    observed_counts["data"] += 1
                if fcfield & 0x08:
                    observed_counts["retry"] += 1
                observed_counts["total"] += 1

                analysis = analyzer.analyze_packet(pkt, capture_channel=channel)
                if analysis:
                    parsed_packets.append(asdict(analysis))

        capture_start_epoch = time.time()
        _sniff = sniff_fn or sniff
        _sniff(
            iface=mon_iface,
            prn=_on_packet,
            timeout=duration_seconds,
            store=False,
        )

        # Analysis phase
        update_targeted_analysis_job(
            analysis_id,
            {
                "status": "ANALYZING",
                "phase": "Extracting 31 AWID3 features and evaluating model",
            },
        )

        packet_count = len(parsed_packets)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        num_windows = int(duration_seconds // AWID3_WINDOW_SECONDS)

        valid_packets = [
            p for p in parsed_packets
            if p.get("timestamp_epoch") is not None
        ]
        valid_packets.sort(key=lambda p: float(p["timestamp_epoch"]))

        if num_windows < 1:
            result = {
                "status": "INSUFFICIENT_DATA",
                "verdict": "INSUFFICIENT_DATA",
                "bssid": bssid,
                "ssid": ssid,
                "channel": channel,
                "duration_seconds": duration_seconds,
                "capture_start_epoch": capture_start_epoch,
                "packet_count": packet_count,
                "threshold": min_packets_threshold,
                "observed_counts": observed_counts,
                "prediction": None,
                "label": "Insufficient Data",
                "normal_probability": None,
                "attack_probability": None,
                "features": None,
                "feature_vector": None,
                "capture_interval": None,
                "decisive_window_index": None,
                "decisive_interval": None,
                "evaluated_windows_count": 0,
                "total_windows_count": num_windows,
                "windows": [],
                "message": (
                    f"Capture duration ({duration_seconds}s) is shorter than the required {AWID3_WINDOW_SECONDS}s "
                    "AWID3 feature window. No valid 5-second window could be formed."
                ),
                "disclaimer": (
                    "Analysis reflects observed temporal traffic attributed to this BSSID during the capture window. "
                    "Insufficient traffic was observed during the sampling window to draw a valid statistical conclusion."
                ),
            }
            update_targeted_analysis_job(
                analysis_id,
                {
                    "status": "COMPLETED",
                    "phase": "Completed (Insufficient Data)",
                    "result_json": result,
                    "completed_at": now_iso,
                },
            )
        elif not valid_packets:
            result = {
                "status": "INSUFFICIENT_DATA",
                "verdict": "INSUFFICIENT_DATA",
                "bssid": bssid,
                "ssid": ssid,
                "channel": channel,
                "duration_seconds": duration_seconds,
                "capture_start_epoch": capture_start_epoch,
                "packet_count": 0,
                "threshold": min_packets_threshold,
                "observed_counts": observed_counts,
                "prediction": None,
                "label": "Insufficient Data",
                "normal_probability": None,
                "attack_probability": None,
                "features": None,
                "feature_vector": None,
                "capture_interval": None,
                "decisive_window_index": None,
                "decisive_interval": None,
                "evaluated_windows_count": 0,
                "total_windows_count": num_windows,
                "windows": [],
                "message": (
                    f"Captured 0 packets for {bssid}, which is below the minimum threshold of "
                    f"{min_packets_threshold} packets required for reliable AWID3 ML inference. "
                    "Sparsely populated feature windows produce uncalibrated model predictions. "
                    "No inference was run."
                ),
                "disclaimer": (
                    "Analysis reflects observed temporal traffic attributed to this BSSID during the capture window. "
                    "Insufficient traffic was observed during the sampling window to draw a valid statistical conclusion."
                ),
            }
            update_targeted_analysis_job(
                analysis_id,
                {
                    "status": "COMPLETED",
                    "phase": "Completed (Insufficient Data)",
                    "result_json": result,
                    "completed_at": now_iso,
                },
            )
        else:
            base_timestamp = capture_start_epoch
            windows_data: list[dict[str, Any]] = []
            inference_service: V3InferenceService | None = None

            for i in range(num_windows):
                w_start_offset = i * AWID3_WINDOW_SECONDS
                w_end_offset = (i + 1) * AWID3_WINDOW_SECONDS
                w_start_epoch = base_timestamp + w_start_offset
                w_end_epoch = base_timestamp + w_end_offset
                interval_label = f"[{w_start_offset:.1f}s - {w_end_offset:.1f}s]"

                # Strict chronological 5-second slice:
                # [w_start_epoch, w_end_epoch) for initial windows, <= w_end_epoch for final full window
                if i == num_windows - 1:
                    w_pkts = [
                        p for p in valid_packets
                        if w_start_epoch <= float(p["timestamp_epoch"]) <= w_end_epoch
                    ]
                else:
                    w_pkts = [
                        p for p in valid_packets
                        if w_start_epoch <= float(p["timestamp_epoch"]) < w_end_epoch
                    ]

                if len(w_pkts) < min_packets_threshold:
                    windows_data.append({
                        "window_index": i,
                        "interval_label": interval_label,
                        "window_start": w_start_epoch,
                        "window_end": w_end_epoch,
                        "duration_seconds": AWID3_WINDOW_SECONDS,
                        "packet_count": len(w_pkts),
                        "status": "INSUFFICIENT_DATA",
                        "verdict": "INSUFFICIENT_DATA",
                        "prediction": None,
                        "label": "Insufficient Data",
                        "normal_probability": None,
                        "attack_probability": None,
                        "features": None,
                        "feature_vector": None,
                    })
                else:
                    if inference_service is None:
                        inference_service = V3InferenceService()
                    inf_res = inference_service.analyze_window(
                        w_pkts,
                        window_seconds=AWID3_WINDOW_SECONDS,
                    )

                    res_features = inf_res.get("features")
                    res_vector = inf_res.get("feature_vector")
                    if not isinstance(res_features, dict):
                        raise ValueError(
                            f"Inference result missing or invalid 'features' dictionary: {type(res_features).__name__}"
                        )
                    if not isinstance(res_vector, list):
                        raise ValueError(
                            f"Inference result missing or invalid 'feature_vector' list: {type(res_vector).__name__}"
                        )

                    missing_canonical = [
                        name for name in V3_FEATURE_NAMES
                        if name not in res_features or res_features[name] is None
                    ]
                    if missing_canonical:
                        raise ValueError(
                            f"Missing canonical AWID3 feature in targeted inference result: {missing_canonical}"
                        )

                    if len(res_vector) != V3_FEATURE_COUNT:
                        raise ValueError(
                            f"Expected {V3_FEATURE_COUNT} values in feature vector, got {len(res_vector)}"
                        )

                    for idx, feat_name in enumerate(V3_FEATURE_NAMES):
                        raw_feat = res_features[feat_name]
                        if isinstance(raw_feat, bool):
                            raise ValueError(
                                f"Canonical AWID3 feature '{feat_name}' has boolean value {raw_feat!r}; must be a finite numeric float."
                            )
                        try:
                            exp_val = float(raw_feat)
                        except (TypeError, ValueError, OverflowError) as err:
                            raise ValueError(
                                f"Canonical AWID3 feature '{feat_name}' cannot be converted to float: {raw_feat!r}"
                            ) from err
                        if not math.isfinite(exp_val):
                            raise ValueError(
                                f"Canonical AWID3 feature '{feat_name}' has non-finite value: {exp_val}"
                            )

                        raw_vec = res_vector[idx]
                        if isinstance(raw_vec, bool):
                            raise ValueError(
                                f"Feature vector value at index {idx} ('{feat_name}') has boolean value {raw_vec!r}; must be a finite numeric float."
                            )
                        try:
                            act_val = float(raw_vec)
                        except (TypeError, ValueError, OverflowError) as err:
                            raise ValueError(
                                f"Feature vector value at index {idx} ('{feat_name}') cannot be converted to float: {raw_vec!r}"
                            ) from err
                        if not math.isfinite(act_val):
                            raise ValueError(
                                f"Feature vector value at index {idx} ('{feat_name}') has non-finite value: {act_val}"
                            )

                        if act_val != exp_val:
                            raise ValueError(
                                f"Feature vector value mismatch for '{feat_name}' at index {idx}: "
                                f"vector has {act_val}, features dict has {exp_val}"
                            )

                    windows_data.append({
                        "window_index": i,
                        "interval_label": interval_label,
                        "window_start": w_start_epoch,
                        "window_end": w_end_epoch,
                        "duration_seconds": AWID3_WINDOW_SECONDS,
                        "packet_count": inf_res.get("total_packets", len(w_pkts)),
                        "status": "COMPLETED",
                        "verdict": "ATTACK" if inf_res["prediction"] == 1 else "NORMAL",
                        "prediction": inf_res["prediction"],
                        "label": inf_res["label"],
                        "normal_probability": inf_res["normal_probability"],
                        "attack_probability": inf_res["attack_probability"],
                        "features": res_features,
                        "feature_vector": res_vector,
                    })

            evaluated = [w for w in windows_data if w["status"] == "COMPLETED"]

            if not evaluated:
                result = {
                    "status": "INSUFFICIENT_DATA",
                    "verdict": "INSUFFICIENT_DATA",
                    "bssid": bssid,
                    "ssid": ssid,
                    "channel": channel,
                    "duration_seconds": duration_seconds,
                    "capture_start_epoch": capture_start_epoch,
                    "packet_count": packet_count,
                    "threshold": min_packets_threshold,
                    "observed_counts": observed_counts,
                    "prediction": None,
                    "label": "Insufficient Data",
                    "normal_probability": None,
                    "attack_probability": None,
                    "features": None,
                    "feature_vector": None,
                    "capture_interval": None,
                    "decisive_window_index": None,
                    "decisive_interval": None,
                    "evaluated_windows_count": 0,
                    "total_windows_count": num_windows,
                    "windows": windows_data,
                    "message": (
                        f"Captured {packet_count} packets for {bssid} across {num_windows} 5-second window(s), "
                        f"but no single window reached the minimum threshold of {min_packets_threshold} packets "
                        "required for reliable AWID3 ML inference. "
                        "Sparsely populated feature windows produce uncalibrated model predictions. "
                        "No inference was run."
                    ),
                    "disclaimer": (
                        "Analysis reflects observed temporal traffic attributed to this BSSID during the capture window. "
                        "Insufficient traffic was observed during the sampling window to draw a valid statistical conclusion."
                    ),
                }
                update_targeted_analysis_job(
                    analysis_id,
                    {
                        "status": "COMPLETED",
                        "phase": "Completed (Insufficient Data)",
                        "result_json": result,
                        "completed_at": now_iso,
                    },
                )
            else:
                attacks = [w for w in evaluated if w["prediction"] == 1]
                if attacks:
                    decisive = max(attacks, key=lambda w: w.get("attack_probability") or 0.0)
                else:
                    decisive = evaluated[0]

                result = {
                    "status": "COMPLETED",
                    "verdict": decisive["verdict"],
                    "prediction": decisive["prediction"],
                    "label": decisive["label"],
                    "bssid": bssid,
                    "ssid": ssid,
                    "channel": channel,
                    "duration_seconds": duration_seconds,
                    "capture_start_epoch": capture_start_epoch,
                    "packet_count": packet_count,
                    "threshold": min_packets_threshold,
                    "normal_probability": decisive["normal_probability"],
                    "attack_probability": decisive["attack_probability"],
                    "observed_counts": observed_counts,
                    "features": decisive["features"],
                    "feature_vector": decisive["feature_vector"],
                    "capture_interval": decisive["interval_label"],
                    "decisive_window_index": decisive["window_index"],
                    "decisive_interval": decisive["interval_label"],
                    "evaluated_windows_count": len(evaluated),
                    "total_windows_count": num_windows,
                    "windows": windows_data,
                    "disclaimer": (
                        "Analysis reflects observed temporal traffic attributed to this BSSID during the capture window. "
                        f"The overall verdict and selected 31-feature vector represent the decisive evaluated 5-second window ({decisive['interval_label']}). "
                        "Individual 5-second window results remain available in the 'windows' telemetry. "
                        "A detected attack indicates malicious traffic targeting or mimicking this BSSID, not that the "
                        "hardware access point itself is inherently malicious."
                    ),
                }
                update_targeted_analysis_job(
                    analysis_id,
                    {
                        "status": "COMPLETED",
                        "phase": "Completed",
                        "result_json": result,
                        "completed_at": now_iso,
                    },
                )

    except Exception as exc:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        update_targeted_analysis_job(
            analysis_id,
            {
                "status": "FAILED",
                "phase": "Failed",
                "error_message": str(exc),
                "completed_at": now_iso,
            },
        )

    finally:
        try:
            # Failure-safe cleanup with explicit state verification
            cleanup_errors: list[str] = []
            restoration_verified = False

            # 1. Identify candidate monitor interface to restore
            target_mon = mon_iface or mon_exc_iface

            # Preliminary adapter inspection (isolated from restoration attempt)
            adapter_state_pre: dict[str, Any] | None = None
            pre_interfaces: list[dict[str, Any]] = []
            pre_inspect_error: Exception | None = None
            try:
                adapter_state_pre = read_adapter_status()
                if (
                    isinstance(adapter_state_pre, dict)
                    and adapter_state_pre.get("available") is True
                    and adapter_state_pre.get("state") == "ready"
                    and isinstance(adapter_state_pre.get("interfaces"), list)
                ):
                    pre_interfaces = adapter_state_pre["interfaces"]
            except Exception as exc_pre:
                pre_inspect_error = exc_pre

            # 2. Attempt restoration if needed
            if enable_mode_cleaned:
                # enable_monitor_mode exception indicated cleanup was already completed
                pass
            elif target_mon:
                try:
                    restore_managed_mode(target_mon, original_interface=interface)
                except Exception as mon_err:
                    cleanup_errors.append(f"Monitor restoration error: {mon_err}")
            else:
                # No monitor interface known: use adapter inspection to discover a matching derived monitor VIF
                if pre_inspect_error is not None:
                    cleanup_errors.append(
                        f"Preliminary adapter inspection failed ({pre_inspect_error}); "
                        f"original interface '{interface}' cannot be positively verified as managed."
                    )
                elif (
                    not isinstance(adapter_state_pre, dict)
                    or adapter_state_pre.get("available") is not True
                    or adapter_state_pre.get("state") != "ready"
                    or not isinstance(adapter_state_pre.get("interfaces"), list)
                ):
                    msg = adapter_state_pre.get('message', 'not ready') if isinstance(adapter_state_pre, dict) else 'invalid format'
                    cleanup_errors.append(
                        f"Preliminary adapter inspection unavailable ({msg}); "
                        f"original interface '{interface}' cannot be positively verified as managed."
                    )
                else:
                    # Look for a precisely matching derived monitor VIF or the interface itself in monitor mode
                    candidate_mon_names = {f"{interface}mon", interface}
                    for iface_item in pre_interfaces:
                        if isinstance(iface_item, dict):
                            iname = iface_item.get("name", "")
                            imode = iface_item.get("mode")
                            if (
                                iname in candidate_mon_names
                                or is_derived_monitor_vif(interface, iname)
                            ) and imode == "monitor":
                                target_mon = iname
                                break

                    if target_mon:
                        try:
                            restore_managed_mode(target_mon, original_interface=interface)
                        except Exception as mon_err:
                            cleanup_errors.append(f"Monitor restoration error: {mon_err}")
                    else:
                        # No monitor VIF discovered; check if the original interface can be positively verified as managed
                        orig_check = next(
                            (i for i in pre_interfaces if isinstance(i, dict) and i.get("name") == interface),
                            None,
                        )
                        if not orig_check or orig_check.get("mode") != "managed":
                            err_detail = f" after enable failure: {enable_mode_error}" if enable_mode_error else ""
                            cleanup_errors.append(
                                f"Monitor interface could not be identified safely and original interface '{interface}' "
                                f"could not be positively verified as managed{err_detail}."
                            )

            # 3. Explicitly read actual adapter state to verify restoration
            restoration_verified = False
            try:
                adapter_state_post = read_adapter_status()
                if (
                    not isinstance(adapter_state_post, dict)
                    or adapter_state_post.get("available") is not True
                    or adapter_state_post.get("state") != "ready"
                    or not isinstance(adapter_state_post.get("interfaces"), list)
                ):
                    msg = adapter_state_post.get("message") if isinstance(adapter_state_post, dict) else "Invalid adapter status format"
                    cleanup_errors.append(f"Adapter state uncertain after cleanup: {msg}.")
                else:
                    post_interfaces = adapter_state_post["interfaces"]
                    orig_info = next(
                        (i for i in post_interfaces if isinstance(i, dict) and i.get("name") == interface),
                        None,
                    )

                    if not orig_info:
                        cleanup_errors.append(
                            f"Verification failed: original interface '{interface}' not found in system interfaces."
                        )
                    elif orig_info.get("mode") != "managed":
                        cleanup_errors.append(
                            f"Verification failed: original interface '{interface}' is in mode '{orig_info.get('mode')}' (expected 'managed')."
                        )
                    else:
                        # Verify no monitor interfaces for this adapter remain active
                        mon_vifs_still_active = [
                            i.get("name") for i in post_interfaces
                            if isinstance(i, dict)
                            and i.get("mode") == "monitor"
                            and (
                                (target_mon and i.get("name") == target_mon)
                                or i.get("name") == f"{interface}mon"
                                or is_derived_monitor_vif(interface, i.get("name", ""))
                            )
                        ]
                        if mon_vifs_still_active:
                            cleanup_errors.append(
                                f"Verification failed: monitor interface(s) still active: {', '.join(mon_vifs_still_active)}."
                            )
                        elif not cleanup_errors:
                            restoration_verified = True
            except Exception as post_err:
                cleanup_errors.append(f"Post-restoration adapter verification failed: {post_err}")

            # 4. Scanner restart / verification in cleanup
            if scanner_was_running is True:
                if not restoration_verified:
                    cleanup_errors.append(
                        "Scanner was not restarted because monitor restoration could not be verified."
                    )
                elif scanner_confirmed_stopped is True:
                    # Scanner was positively confirmed stopped and restoration is verified: restart once and verify
                    try:
                        start_res, start_code = start_scanner(interface=interface)
                        if start_code != 202 and not (isinstance(start_res, dict) and start_res.get("ok") is True):
                            err_msg = start_res.get("message") if isinstance(start_res, dict) else None
                            cleanup_errors.append(
                                f"Scanner restart error: {err_msg or f'code {start_code}'}."
                            )
                        else:
                            scan_ok, scan_err = verify_scanner_running_on_interface(interface)
                            if not scan_ok:
                                cleanup_errors.append(
                                    scan_err or f"Scanner resumed on unexpected interface (expected '{interface}')."
                                )
                    except Exception as scan_err:
                        cleanup_errors.append(f"Scanner restart exception: {scan_err}")
                else:
                    # Stopping failed or stopped state was not confirmed: inspect current scanner status
                    current_scanner_status: Any = None
                    read_scan_exc: Exception | None = None
                    try:
                        current_scanner_status = read_scanner_status()
                    except Exception as exc:
                        read_scan_exc = exc

                    if read_scan_exc is not None:
                        cleanup_errors.append(
                            f"Scanner status inspection exception during unconfirmed-stop recovery on '{interface}': {read_scan_exc}"
                        )
                    elif not isinstance(current_scanner_status, dict):
                        cleanup_errors.append(
                            f"Invalid scanner status format during unconfirmed-stop recovery on '{interface}': "
                            f"expected dictionary, got {type(current_scanner_status).__name__}."
                        )
                    else:
                        cur_running = current_scanner_status.get("running")
                        if cur_running is True:
                            # Scanner is already running: do NOT call start_scanner(); verify it is on expected interface
                            try:
                                scan_ok, scan_err = verify_scanner_running_on_interface(interface)
                                if not scan_ok:
                                    cleanup_errors.append(
                                        scan_err or f"Scanner running on unexpected interface (expected '{interface}')."
                                    )
                            except Exception as scan_err:
                                cleanup_errors.append(f"Scanner verification exception on '{interface}': {scan_err}")
                        elif cur_running is False:
                            # Scanner is currently stopped and restoration is verified: restart once and verify
                            try:
                                start_res, start_code = start_scanner(interface=interface)
                                if start_code != 202 and not (isinstance(start_res, dict) and start_res.get("ok") is True):
                                    err_msg = start_res.get("message") if isinstance(start_res, dict) else None
                                    cleanup_errors.append(
                                        f"Scanner restart error: {err_msg or f'code {start_code}'}."
                                    )
                                else:
                                    scan_ok, scan_err = verify_scanner_running_on_interface(interface)
                                    if not scan_ok:
                                        cleanup_errors.append(
                                            scan_err or f"Scanner resumed on unexpected interface (expected '{interface}')."
                                        )
                            except Exception as scan_err:
                                cleanup_errors.append(f"Scanner restart exception: {scan_err}")
                        else:
                            # Ambiguous, missing, or non-boolean status (None, 0, 1, "false", "true", etc.)
                            cleanup_errors.append(
                                f"Ambiguous scanner status during unconfirmed-stop recovery on '{interface}': "
                                f"running={cur_running!r} (expected boolean True or False); scanner was not restarted."
                            )

            cleanup_status = "RESTORED" if (not cleanup_errors and restoration_verified) else "CLEANUP_FAILED"
            cleanup_error_str = "; ".join(cleanup_errors) if cleanup_errors else None

            existing_job = get_targeted_analysis_job(analysis_id)
            cleanup_updates: dict[str, Any] = {
                "cleanup_status": cleanup_status,
                "cleanup_error": cleanup_error_str,
            }
            if cleanup_status == "CLEANUP_FAILED":
                if existing_job and existing_job.get("status") == "COMPLETED":
                    cleanup_updates["phase"] = "Completed (Cleanup Failed)"
                else:
                    cleanup_updates["phase"] = "Failed (Cleanup Failed)"

            update_targeted_analysis_job(analysis_id, cleanup_updates)

        except Exception as unhandled_cleanup_err:
            print(f"Unhandled error during targeted analysis cleanup: {unhandled_cleanup_err}", file=sys.stderr)
            try:
                update_targeted_analysis_job(
                    analysis_id,
                    {
                        "cleanup_status": "CLEANUP_FAILED",
                        "cleanup_error": f"Unhandled cleanup error: {unhandled_cleanup_err}",
                        "phase": "Failed (Cleanup Exception)",
                    },
                )
            except Exception:
                pass
        finally:
            try:
                lock.release()
            except Exception as lock_err:
                print(f"Warning: error releasing adapter lock: {lock_err}", file=sys.stderr)


def start_targeted_analysis(
    bssid: str,
    duration_seconds: float = DEFAULT_ANALYSIS_DURATION,
    min_packets_threshold: int = DEFAULT_MIN_PACKET_THRESHOLD,
    interface: str | None = None,
    csv_path: Path | None = None,
) -> tuple[dict[str, Any], int]:
    """Validate request, acquire lock before job creation, and launch worker."""
    if not isinstance(bssid, str) or not BSSID_PATTERN.match(bssid.strip()):
        return {
            "ok": False,
            "message": f"Invalid BSSID format: {bssid!r}. Expected format: XX:XX:XX:XX:XX:XX.",
        }, 400

    if (
        isinstance(duration_seconds, bool)
        or not isinstance(duration_seconds, (int, float))
        or not math.isfinite(duration_seconds)
        or duration_seconds <= 0.0
        or duration_seconds > MAX_ANALYSIS_DURATION
    ):
        return {
            "ok": False,
            "message": (
                f"Invalid duration_seconds: {duration_seconds!r}. "
                f"Must be a finite positive number <= {MAX_ANALYSIS_DURATION} seconds."
            ),
        }, 400

    if (
        isinstance(min_packets_threshold, bool)
        or not isinstance(min_packets_threshold, int)
        or min_packets_threshold <= 0
    ):
        return {
            "ok": False,
            "message": (
                f"Invalid min_packets_threshold: {min_packets_threshold!r}. "
                "Must be a positive integer."
            ),
        }, 400

    clean_bssid = bssid.strip().upper()

    # 1. Acquire adapter operation lock BEFORE creating an accepted job or returning 202
    lock = AdapterProcessLock()
    if not lock.acquire():
        return {
            "ok": False,
            "message": "Another adapter operation is currently in progress. Please wait for it to complete.",
        }, 409

    lock_transferred = False
    try:
        # 2. Check for concurrent active analysis job in SQLite
        active_job = get_active_targeted_analysis_job()
        if active_job:
            return {
                "ok": False,
                "message": f"An analysis is already in progress for network {active_job['bssid']}.",
                "analysis_id": active_job["analysis_id"],
                "status": active_job["status"],
                "phase": active_job["phase"],
            }, 409

        # 3. Check for global capture service conflict
        capture_status = read_capture_status()
        if not isinstance(capture_status, dict):
            return {
                "ok": False,
                "message": (
                    f"Invalid packet capture status format: expected dictionary, got {type(capture_status).__name__}."
                ),
            }, 503
        capture_running = capture_status.get("running")
        if capture_running is True:
            return {
                "ok": False,
                "message": "Cannot start targeted analysis while the global packet capture service is active.",
            }, 409
        if capture_running is not False:
            return {
                "ok": False,
                "message": (
                    f"Ambiguous packet capture service status: running={capture_running!r} (expected boolean True or False)."
                ),
            }, 503

        # 4. Check scan freshness and lookup network
        network, err = get_network_from_fresh_scan(clean_bssid, csv_path=csv_path)
        if err:
            status_code = 412 if "stale" in err.lower() or ">" in err else 404
            return {
                "ok": False,
                "message": err,
            }, status_code

        # 5. Adapter interface selection (strictly validated against read_adapter_status)
        validated_interface, iface_err = select_valid_adapter(interface)
        if iface_err or not validated_interface:
            return {
                "ok": False,
                "message": f"Adapter error: {iface_err}",
            }, 503

        # 6. Create SQLite job record (status: 'STARTING')
        analysis_id = str(uuid.uuid4())
        create_targeted_analysis_job(
            {
                "analysis_id": analysis_id,
                "bssid": clean_bssid,
                "ssid": network["ssid"],
                "channel": network["channel"],
                "interface": validated_interface,
                "duration_seconds": duration_seconds,
                "status": "STARTING",
                "phase": "Adapter operation reserved; starting capture worker",
            }
        )

        # 7. Launch background worker thread with lock ownership transferred
        try:
            thread = threading.Thread(
                target=run_targeted_analysis_task,
                args=(
                    analysis_id,
                    clean_bssid,
                    network["ssid"],
                    network["channel"],
                    validated_interface,
                    duration_seconds,
                    min_packets_threshold,
                    None,  # sniff_fn
                    None,  # verify_channel_fn
                    lock,  # transfer lock ownership
                ),
                daemon=True,
            )
            thread.start()
            lock_transferred = True
        except Exception as thread_err:
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            try:
                update_targeted_analysis_job(
                    analysis_id,
                    {
                        "status": "FAILED",
                        "phase": "Failed (Thread Startup Error)",
                        "error_message": f"Worker thread failed to start: {thread_err}",
                        "cleanup_status": "NOT_REQUIRED",
                        "completed_at": now_iso,
                    },
                )
            except Exception:
                pass
            return {
                "ok": False,
                "message": f"Failed to start analysis worker thread: {thread_err}",
            }, 500

        return {
            "ok": True,
            "analysis_id": analysis_id,
            "bssid": clean_bssid,
            "ssid": network["ssid"],
            "channel": network["channel"],
            "status": "STARTING",
            "phase": "Adapter operation reserved; starting capture worker",
            "message": f"Targeted analysis initiated for {network['ssid']} ({clean_bssid}) on channel {network['channel']}.",
        }, 202

    except Exception as exc:
        return {
            "ok": False,
            "message": f"Failed to initialize analysis job: {exc}",
        }, 500
    finally:
        if not lock_transferred:
            try:
                lock.release()
            except Exception as rel_err:
                print(f"Warning: error releasing adapter lock during startup: {rel_err}", file=sys.stderr)


def get_targeted_analysis_status() -> dict[str, Any]:
    """Return status of active analysis job, running recovery if needed."""
    recover_stale_jobs()
    active_job = get_active_targeted_analysis_job()
    if active_job:
        return {
            "ok": True,
            "active": True,
            "analysis_id": active_job["analysis_id"],
            "bssid": active_job["bssid"],
            "ssid": active_job["ssid"],
            "channel": active_job["channel"],
            "status": active_job["status"],
            "phase": active_job["phase"],
            "cleanup_status": active_job.get("cleanup_status"),
            "cleanup_error": active_job.get("cleanup_error"),
            "duration_seconds": active_job["duration_seconds"],
            "created_at": active_job["created_at"],
            "updated_at": active_job["updated_at"],
        }
    return {
        "ok": True,
        "active": False,
        "message": "No targeted analysis is currently active.",
    }


def get_targeted_analysis_result(analysis_id: str) -> tuple[dict[str, Any], int]:
    """Retrieve the result of an analysis job."""
    recover_stale_jobs()
    job = get_targeted_analysis_job(analysis_id)
    if not job:
        return {
            "ok": False,
            "message": f"Analysis job {analysis_id} not found.",
        }, 404

    return {
        "ok": True,
        "analysis_id": job["analysis_id"],
        "bssid": job["bssid"],
        "ssid": job["ssid"],
        "channel": job["channel"],
        "status": job["status"],
        "phase": job["phase"],
        "cleanup_status": job.get("cleanup_status"),
        "cleanup_error": job.get("cleanup_error"),
        "error_message": job.get("error_message"),
        "result": job.get("result"),
        "created_at": job["created_at"],
        "completed_at": job.get("completed_at"),
    }, 200
