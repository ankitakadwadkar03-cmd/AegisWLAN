"""Comprehensive unit tests for On-Demand Targeted AWID3 Network Analysis."""

from __future__ import annotations

import ast
import csv
import datetime
import multiprocessing
import os
import sqlite3
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth, Dot11Disas

BACKEND_DIR = Path(__file__).resolve().parent
SCANNER_DIR = BACKEND_DIR / "scanner"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

from app import app
import data.incident_store as incident_store
from data.incident_store import (
    create_targeted_analysis_job,
    get_targeted_analysis_job,
    update_targeted_analysis_job,
)
from ml.targeted_analyzer import (
    DEFAULT_ANALYSIS_DURATION,
    DEFAULT_MIN_PACKET_THRESHOLD,
    DEFAULT_SCANNER_POLL_INTERVAL,
    DEFAULT_SCANNER_VERIFY_TIMEOUT,
    MAX_ANALYSIS_DURATION,
    AdapterProcessLock,
    get_network_from_fresh_scan,
    get_targeted_analysis_result,
    get_targeted_analysis_status,
    is_derived_monitor_vif,
    recover_stale_jobs,
    run_targeted_analysis_task,
    select_valid_adapter,
    start_targeted_analysis,
    verify_monitor_channel,
    verify_scanner_running_on_interface,
)
from ml.v3_feature_schema import V3_FEATURE_COUNT, V3_FEATURE_NAMES
from packet_capture.packet_analyzer import (
    PacketAnalyzer,
    extract_reliable_bssid,
    is_frame_for_bssid,
)


TARGET_BSSID = "00:11:22:33:44:55"
OTHER_BSSID = "AA:BB:CC:DD:EE:FF"


@pytest.fixture(autouse=True)
def isolated_test_db(tmp_path, monkeypatch):
    """Ensure every test executes against a fresh, temporary SQLite database and lock file."""
    temp_db = tmp_path / "isolated_test_netshield.db"
    monkeypatch.setattr(incident_store, "DB_PATH", temp_db)
    temp_lock = tmp_path / "isolated_adapter_operation.lock"
    monkeypatch.setattr("ml.targeted_analyzer.LOCK_FILE", temp_lock)
    incident_store.initialize_database()
    yield temp_db


def _multiprocess_lock_worker(lock_path_str: str, q_commands: Any, q_results: Any) -> None:
    """Helper worker process for cross-process file lock testing."""
    lock = None
    try:
        lock = AdapterProcessLock(lock_path=Path(lock_path_str))
        q_results.put(("ready", True))
        while True:
            try:
                cmd = q_commands.get(timeout=25.0)
            except Exception:
                break
            if cmd == "acquire":
                success = lock.acquire()
                q_results.put(("acquire_result", success))
            elif cmd == "release":
                if lock is not None:
                    lock.release()
                q_results.put(("release_result", True))
            elif cmd == "stop":
                break
    except Exception as exc:
        q_results.put(("error", str(exc)))
    finally:
        if lock is not None:
            try:
                lock.release()
            except Exception:
                pass


# -------------------------------------------------------------------------
# 1. 802.11 To/From DS BSSID Extraction & Filtering Tests
# -------------------------------------------------------------------------

def test_dot11_management_bssid_extraction():
    """Verify BSSID extraction for management frames according to 802.11 standard."""
    # Beacon (subtype 8): Addr3 is BSSID
    beacon_pkt = Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=TARGET_BSSID, addr3=TARGET_BSSID)
    assert extract_reliable_bssid(beacon_pkt) == TARGET_BSSID
    assert is_frame_for_bssid(beacon_pkt, TARGET_BSSID) is True
    assert is_frame_for_bssid(beacon_pkt, OTHER_BSSID) is False

    # Probe Request wildcard (subtype 4): Broadcast/no BSSID
    probe_wildcard = Dot11(type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2="11:22:33:44:55:66", addr3="ff:ff:ff:ff:ff:ff")
    assert extract_reliable_bssid(probe_wildcard) is None
    assert is_frame_for_bssid(probe_wildcard, TARGET_BSSID) is False

    # Deauthentication (subtype 12): BSSID is strictly Addr3
    deauth_matching = Dot11(type=0, subtype=12, addr1="11:22:33:44:55:66", addr2=TARGET_BSSID, addr3=TARGET_BSSID)
    assert extract_reliable_bssid(deauth_matching) == TARGET_BSSID
    assert is_frame_for_bssid(deauth_matching, TARGET_BSSID) is True

    # Deauth where addr3 does not match target, even if addr1 or addr2 matches
    deauth_mismatch = Dot11(type=0, subtype=12, addr1=TARGET_BSSID, addr2=TARGET_BSSID, addr3=OTHER_BSSID)
    assert is_frame_for_bssid(deauth_mismatch, TARGET_BSSID) is False
    assert is_frame_for_bssid(deauth_mismatch, OTHER_BSSID) is True

    # Disassociation (subtype 10): BSSID is strictly Addr3
    disas_matching = Dot11(type=0, subtype=10, addr1="11:22:33:44:55:66", addr2=TARGET_BSSID, addr3=TARGET_BSSID)
    assert extract_reliable_bssid(disas_matching) == TARGET_BSSID
    assert is_frame_for_bssid(disas_matching, TARGET_BSSID) is True


def test_dot11_data_frame_to_from_ds_extraction():
    """Verify BSSID extraction for 802.11 Data frames with To/From DS bit combinations."""
    # To DS=0, From DS=0 (IBSS / direct): Addr3 is BSSID
    pkt_ibss = Dot11(type=2, subtype=0, FCfield=0x00, addr1="11:11:11:11:11:11", addr2="22:22:22:22:22:22", addr3=TARGET_BSSID)
    assert extract_reliable_bssid(pkt_ibss) == TARGET_BSSID
    assert is_frame_for_bssid(pkt_ibss, TARGET_BSSID) is True

    # To DS=1, From DS=0 (Uplink, STA -> AP): Addr1 is Receiver / AP BSSID
    pkt_uplink = Dot11(type=2, subtype=0, FCfield=0x01, addr1=TARGET_BSSID, addr2="22:22:22:22:22:22", addr3="33:33:33:33:33:33")
    assert extract_reliable_bssid(pkt_uplink) == TARGET_BSSID
    assert is_frame_for_bssid(pkt_uplink, TARGET_BSSID) is True
    assert is_frame_for_bssid(pkt_uplink, OTHER_BSSID) is False

    # To DS=0, From DS=1 (Downlink, AP -> STA): Addr2 is Transmitter / AP BSSID
    pkt_downlink = Dot11(type=2, subtype=0, FCfield=0x02, addr1="11:11:11:11:11:11", addr2=TARGET_BSSID, addr3="33:33:33:33:33:33")
    assert extract_reliable_bssid(pkt_downlink) == TARGET_BSSID
    assert is_frame_for_bssid(pkt_downlink, TARGET_BSSID) is True
    assert is_frame_for_bssid(pkt_downlink, OTHER_BSSID) is False

    # To DS=1, From DS=1 (WDS bridge): Neither is authoritative BSSID -> Excluded (None)
    pkt_wds = Dot11(type=2, subtype=0, FCfield=0x03, addr1=TARGET_BSSID, addr2="22:22:22:22:22:22", addr3="33:33:33:33:33:33")
    assert extract_reliable_bssid(pkt_wds) is None
    assert is_frame_for_bssid(pkt_wds, TARGET_BSSID) is False


def test_control_frames_excluded():
    """Verify control frames (ACK, CTS, RTS) without BSSID are rejected."""
    pkt_ack = Dot11(type=1, subtype=13, addr1=TARGET_BSSID)
    assert extract_reliable_bssid(pkt_ack) is None
    assert is_frame_for_bssid(pkt_ack, TARGET_BSSID) is False


# -------------------------------------------------------------------------
# 2. Scan Freshness & Atomic Derivation Tests
# -------------------------------------------------------------------------

def test_scan_freshness_and_atomic_derivation(tmp_path):
    """Test scan freshness validation and atomic BSSID/Channel extraction."""
    csv_file = tmp_path / "wifi_scan_results.csv"

    # 1. Missing CSV
    net, err = get_network_from_fresh_scan(TARGET_BSSID, csv_path=csv_file)
    assert net is None
    assert "No network scan results found" in err

    # 2. Write scan CSV with valid row
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["SSID", "BSSID", "Channel", "Frequency", "Signal", "Encryption"])
        writer.writerow(["TestOffice", TARGET_BSSID, "6", "2.437 GHz", "-45 dBm", "WPA2"])

    # Fresh scan (< 180s)
    net, err = get_network_from_fresh_scan(TARGET_BSSID, csv_path=csv_file)
    assert err is None
    assert net is not None
    assert net["bssid"] == TARGET_BSSID
    assert net["ssid"] == "TestOffice"
    assert net["channel"] == 6

    # Target not in CSV
    net_missing, err_missing = get_network_from_fresh_scan(OTHER_BSSID, csv_path=csv_file)
    assert net_missing is None
    assert "was not found" in err_missing

    # 3. Stale CSV (> 180s old)
    stale_time = time.time() - 250.0
    os.utime(csv_file, (stale_time, stale_time))

    net_stale, err_stale = get_network_from_fresh_scan(TARGET_BSSID, csv_path=csv_file)
    assert net_stale is None
    assert "stale" in err_stale.lower()


# -------------------------------------------------------------------------
# 3. Adapter Process Locking Tests
# -------------------------------------------------------------------------

def test_adapter_process_lock(tmp_path):
    """Verify that AdapterProcessLock enforces mutual exclusion across instances."""
    lock_file = tmp_path / "adapter_operation.lock"

    lock1 = AdapterProcessLock(lock_path=lock_file)
    lock2 = AdapterProcessLock(lock_path=lock_file)

    assert lock1.acquire() is True
    assert lock_file.exists()

    # Second acquire must fail
    assert lock2.acquire() is False

    # Release lock1
    lock1.release()

    # Now lock2 should succeed
    assert lock2.acquire() is True
    lock2.release()


def test_cross_process_adapter_lock_mutual_exclusion(tmp_path):
    """Verify genuine cross-process mutual exclusion of AdapterProcessLock using multiprocessing.

    1. Process 1 acquires lock on a shared temporary lock file.
    2. Process 2 attempts to acquire lock on the same file -> returns False.
    3. Process 1 releases the lock.
    4. Process 2 attempts to acquire the lock again -> returns True.
    5. Process 2 releases the lock.
    6. Ensures proper timeouts and cleanup of child processes.
    """
    shared_lock_file = str(tmp_path / "shared_cross_process.lock")

    q1_cmd = multiprocessing.Queue()
    q1_res = multiprocessing.Queue()
    q2_cmd = multiprocessing.Queue()
    q2_res = multiprocessing.Queue()

    p1 = multiprocessing.Process(
        target=_multiprocess_lock_worker,
        args=(shared_lock_file, q1_cmd, q1_res),
    )
    p2 = multiprocessing.Process(
        target=_multiprocess_lock_worker,
        args=(shared_lock_file, q2_cmd, q2_res),
    )

    try:
        p1.start()
        p2.start()

        # Wait for both processes to spawn and initialize
        msg1, val1 = q1_res.get(timeout=30.0)
        assert msg1 == "ready"
        msg2, val2 = q2_res.get(timeout=30.0)
        assert msg2 == "ready"

        # Step 1: Process 1 acquires lock
        q1_cmd.put("acquire")
        msg1, val1 = q1_res.get(timeout=10.0)
        assert msg1 == "acquire_result"
        assert val1 is True

        # Step 2: Process 2 attempts to acquire lock while Process 1 holds it -> must fail
        q2_cmd.put("acquire")
        msg2, val2 = q2_res.get(timeout=10.0)
        assert msg2 == "acquire_result"
        assert val2 is False

        # Step 3: Process 1 releases lock
        q1_cmd.put("release")
        msg3, val3 = q1_res.get(timeout=10.0)
        assert msg3 == "release_result"
        assert val3 is True

        # Step 4: Process 2 attempts to acquire lock after Process 1 release -> must succeed
        q2_cmd.put("acquire")
        msg4, val4 = q2_res.get(timeout=10.0)
        assert msg4 == "acquire_result"
        assert val4 is True

        # Step 5: Process 2 releases lock
        q2_cmd.put("release")
        msg5, val5 = q2_res.get(timeout=10.0)
        assert msg5 == "release_result"
        assert val5 is True

        # Clean shutdown of worker processes
        q1_cmd.put("stop")
        q2_cmd.put("stop")
    finally:
        p1.join(timeout=3.0)
        if p1.is_alive():
            p1.terminate()
            p1.join(timeout=2.0)

        p2.join(timeout=3.0)
        if p2.is_alive():
            p2.terminate()
            p2.join(timeout=2.0)


# -------------------------------------------------------------------------
# 4. Packet Sufficiency Enforcement Tests
# -------------------------------------------------------------------------

def _generate_synthetic_dot11_packet(bssid: str, subtype: int = 8, fcfield: int = 0):
    """Helper to generate a mock packet suitable for PacketAnalyzer."""
    pkt = Dot11(
        type=0 if subtype in (8, 10, 12) else 2,
        subtype=subtype,
        FCfield=fcfield,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2=bssid,
        addr3=bssid,
    )
    return pkt


def test_sparse_window_packet_sufficiency_enforcement():
    """Verify that fewer than 15 packets yields INSUFFICIENT_DATA without calling inference."""
    job_id = f"test-job-sparse-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 5.0,
    })

    # Only 5 packets (below threshold of 15)
    sparse_packets = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(5)]

    def mock_sniff(iface, prn, timeout, store):
        for pkt in sparse_packets:
            prn(pkt)

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_inf:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=5.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

        # Inference service must NOT have been called
        mock_inf.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job is not None
    assert job.get("error_message") is None, f"Job failed with error: {job.get('error_message')}"
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result is not None
    assert result["verdict"] == "INSUFFICIENT_DATA"
    assert result["packet_count"] == 5
    assert result["threshold"] == 15
    assert result["normal_probability"] is None
    assert result["attack_probability"] is None
    assert result["features"] is None
    assert result["observed_counts"]["beacons"] == 5


def test_sufficient_window_mocked_inference_unit_test():
    """Unit test: verify exact packet collection, window duration, 31 features, and probability propagation with mocked inference."""
    job_id = f"test-job-mocked-inf-{uuid.uuid4()}"
    duration = 5.0
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": duration,
    })

    # 18 packets (>= 15)
    sufficient_packets = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(18)]

    def mock_sniff(iface, prn, timeout, store):
        for pkt in sufficient_packets:
            prn(pkt)

    mock_features = {name: float(i) * 1.5 for i, name in enumerate(V3_FEATURE_NAMES)}
    mock_feature_vector = [float(i) * 1.5 for i in range(31)]
    mock_inf_return = {
        "prediction": 1,
        "label": "Attack (Impersonation)",
        "normal_probability": 0.08,
        "attack_probability": 0.92,
        "total_packets": 18,
        "features": mock_features,
        "feature_vector": mock_feature_vector,
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.return_value = mock_inf_return

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=duration,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

        # 1. Verify V3InferenceService was instantiated
        mock_v3_cls.assert_called_once()

        # 2. Verify exact packet collection and window duration passed to analyze_window
        mock_v3_instance.analyze_window.assert_called_once()
        call_args, call_kwargs = mock_v3_instance.analyze_window.call_args
        passed_packets = call_args[0]
        assert len(passed_packets) == 18
        assert call_kwargs.get("window_seconds") == duration
        for pkt_dict in passed_packets:
            assert isinstance(pkt_dict, dict)
            assert pkt_dict.get("frame_type") == "Management"
            assert pkt_dict.get("packet_type") == "Beacon"
            assert pkt_dict.get("bssid") == TARGET_BSSID

    # 3. Verify prediction and probability propagation into job result
    job = get_targeted_analysis_job(job_id)
    assert job is not None
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result is not None
    assert result["verdict"] == "ATTACK"
    assert result["prediction"] == 1
    assert result["label"] == "Attack (Impersonation)"
    assert result["normal_probability"] == 0.08
    assert result["attack_probability"] == 0.92
    assert result["packet_count"] == 18
    assert result["threshold"] == 15
    assert result["duration_seconds"] == duration

    # 4. Verify exactly 31 features and feature_vector
    assert result["features"] == mock_features
    assert len(result["features"]) == 31
    assert result["feature_vector"] == mock_feature_vector
    assert len(result["feature_vector"]) == 31


def test_sufficient_window_normal_prediction_propagation():
    """Unit test: verify that prediction == 0 propagates verdict as 'NORMAL' and probabilities correctly."""
    job_id = f"test-job-normal-inf-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 5.0,
    })

    sufficient_packets = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(16)]

    def mock_sniff(iface, prn, timeout, store):
        for pkt in sufficient_packets:
            prn(pkt)

    mock_inf_return = {
        "prediction": 0,
        "label": "Normal",
        "normal_probability": 0.96,
        "attack_probability": 0.04,
        "total_packets": 16,
        "features": {name: 0.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [0.0] * 31,
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.return_value = mock_inf_return

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=5.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result["verdict"] == "NORMAL"
    assert result["prediction"] == 0
    assert result["normal_probability"] == 0.96
    assert result["attack_probability"] == 0.04


def test_sufficient_window_runs_authoritative_inference():
    """Integration test: Verify real end-to-end execution against frozen AWID3 model with >= 15 packets."""
    job_id = f"test-job-sufficient-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 5.0,
    })

    # 18 packets (>= 15)
    sufficient_packets = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(18)]

    def mock_sniff(iface, prn, timeout, store):
        for pkt in sufficient_packets:
            prn(pkt)

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=5.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

    job = get_targeted_analysis_job(job_id)
    assert job is not None
    assert job.get("error_message") is None, f"Job failed with error: {job.get('error_message')}"
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result is not None
    assert result["verdict"] in ("NORMAL", "ATTACK")
    assert result["packet_count"] == 18
    assert result["normal_probability"] is not None
    assert result["attack_probability"] is not None
    assert 0.0 <= result["normal_probability"] <= 1.0
    assert 0.0 <= result["attack_probability"] <= 1.0
    assert pytest.approx(result["normal_probability"] + result["attack_probability"], abs=1e-4) == 1.0
    assert result["feature_vector"] is not None
    assert len(result["feature_vector"]) == 31
    assert result["features"] is not None
    assert len(result["features"]) == 31


# -------------------------------------------------------------------------
# 5. Safe Adapter Lifecycle Tests
# -------------------------------------------------------------------------

def test_safe_adapter_lifecycle_scanner_resume():
    """Verify scanner is paused if running, and resumed after analysis completion."""
    job_id = f"test-lifecycle-resume-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon") as mock_enable, \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[{"running": True}, {"running": False}, {"running": True, "interface": "wlan0mon"}]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)) as mock_stop_scanner, \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)) as mock_start_scanner:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

        # Scanner was running -> stop called, then start called
        mock_stop_scanner.assert_called_once()
        mock_start_scanner.assert_called_once_with(interface="wlan0")
        # Monitor mode was enabled and restored
        mock_enable.assert_called_once_with("wlan0")
        mock_restore.assert_called_once_with("wlan0mon", original_interface="wlan0")


def test_safe_adapter_lifecycle_cleanup_on_error():
    """Verify monitor mode cleanup runs even when sniffing fails."""
    job_id = f"test-lifecycle-error-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    def failing_sniff(**kwargs):
        raise RuntimeError("Sniff hardware failure")

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=failing_sniff,
        )

        mock_restore.assert_called_once_with("wlan0mon", original_interface="wlan0")

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "Sniff hardware failure" in job["error_message"]


# -------------------------------------------------------------------------
# 6. Crash Recovery Safeguards Tests
# -------------------------------------------------------------------------

def test_stale_job_crash_recovery():
    """Verify crash recovery inspects hardware, cleans orphaned vifs, and fails stale jobs."""
    job_id = f"test-stale-crash-{uuid.uuid4()}"
    # Create job with timestamp in the past
    past_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "monitor_interface": "wlan0mon",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing traffic",
        "scanner_was_running": 1,
        "created_at": past_iso,
        "updated_at": past_iso,
    })

    mock_adapter_before = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0mon", "mode": "monitor"},
            {"name": "wlan0", "mode": "managed"},
        ]
    }
    mock_adapter_after = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
        ]
    }

    with patch("ml.targeted_analyzer.read_adapter_status", side_effect=[mock_adapter_before, mock_adapter_after]), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[{"running": False}, {"running": True, "interface": "wlan0mon"}]), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)) as mock_start_scanner:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) >= 1
        assert any(j["analysis_id"] == job_id for j in recovered)

        # Restored the leftover monitor interface
        mock_restore.assert_called_with("wlan0mon", original_interface="wlan0")
        # Restored scanner because scanner_was_running was 1 on original interface
        mock_start_scanner.assert_called_once_with(interface="wlan0")

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "timed out" in job["error_message"].lower()
    assert job["cleanup_status"] == "RESTORED"


# -------------------------------------------------------------------------
# 7. Flask API Endpoints Integration Tests
# -------------------------------------------------------------------------

@pytest.fixture
def client():
    app.config["TESTING"] = True
    with app.test_client() as client:
        yield client


def test_api_analyze_validation(client):
    """Test /api/ml/network/analyze input validation."""
    # Invalid BSSID format
    resp = client.post("/api/ml/network/analyze", json={"bssid": "invalid-mac"})
    assert resp.status_code == 400
    assert "Invalid BSSID format" in resp.get_json()["message"]


def test_api_analyze_conflict_with_capture_service(client):
    """Test /api/ml/network/analyze rejects request when global capture service is active."""
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": True}):
        resp = client.post("/api/ml/network/analyze", json={"bssid": TARGET_BSSID})
        assert resp.status_code == 409
        assert "global packet capture" in resp.get_json()["message"]


def test_api_analyze_lifecycle_and_status(client, tmp_path):
    """Test /api/ml/network/analyze initiates job, status returns it, and result endpoint returns it."""
    csv_file = tmp_path / "wifi_scan_results.csv"
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["SSID", "BSSID", "Channel", "Frequency", "Signal", "Encryption"])
        writer.writerow(["MyAP", TARGET_BSSID, "11", "2.462 GHz", "-50 dBm", "WPA2"])

    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 11}
        ]
    }

    def _mock_task(*args, **kwargs):
        if args and hasattr(args[-1], "release"):
            args[-1].release()

    with patch("ml.targeted_analyzer.SCAN_RESULTS_CSV", csv_file), \
         patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.run_targeted_analysis_task", side_effect=_mock_task):

        # 1. Start analysis
        resp = client.post("/api/ml/network/analyze", json={"bssid": TARGET_BSSID, "duration_seconds": 5})
        assert resp.status_code == 202
        data = resp.get_json()
        assert data["ok"] is True
        analysis_id = data["analysis_id"]
        assert analysis_id is not None
        assert data["channel"] == 11
        assert data["ssid"] == "MyAP"

        # 2. Status endpoint
        status_resp = client.get("/api/ml/network/status")
        assert status_resp.status_code == 200
        status_data = status_resp.get_json()
        assert status_data["ok"] is True
        assert status_data["active"] is True
        assert status_data["analysis_id"] == analysis_id

        # 3. Result endpoint while starting
        res_resp = client.get(f"/api/ml/network/result/{analysis_id}")
        assert res_resp.status_code == 200
        res_data = res_resp.get_json()
        assert res_data["analysis_id"] == analysis_id
        assert res_data["status"] == "STARTING"

        # 4. Result endpoint for non-existent job
        not_found = client.get("/api/ml/network/result/non-existent-uuid")
        assert not_found.status_code == 404


# -------------------------------------------------------------------------
# 8. Explicit Safety Repairs Verification Tests
# -------------------------------------------------------------------------

def test_lock_file_never_unlinked(tmp_path):
    """Safety 1: Verify adapter_operation.lock is persistent and NEVER unlinked."""
    lock_file = tmp_path / "adapter_operation.lock"
    lock = AdapterProcessLock(lock_path=lock_file)

    # Acquire and release
    assert lock.acquire() is True
    assert lock_file.exists()
    assert lock_file.stat().st_size >= 1
    lock.release()
    # File must still exist after normal release!
    assert lock_file.exists()
    assert lock_file.stat().st_size >= 1

    # Acquire again, enter/exit context manager
    with AdapterProcessLock(lock_path=lock_file):
        assert lock_file.exists()
    assert lock_file.exists()


def test_lock_acquisition_before_job_acceptance_rejects_with_409(tmp_path):
    """Safety 2: If lock is owned by another operation, reject with 409 and create NO job."""
    csv_file = tmp_path / "wifi_scan_results.csv"
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["SSID", "BSSID", "Channel", "Frequency", "Signal", "Encryption"])
        writer.writerow(["MyAP", TARGET_BSSID, "6", "2.437 GHz", "-50 dBm", "WPA2"])

    # Hold the lock with an external instance
    holding_lock = AdapterProcessLock()
    assert holding_lock.acquire() is True

    try:
        with patch("ml.targeted_analyzer.SCAN_RESULTS_CSV", csv_file), \
             patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}):

            resp, code = start_targeted_analysis(TARGET_BSSID, csv_path=csv_file)
            assert code == 409
            assert resp["ok"] is False
            assert "Another adapter operation is currently in progress" in resp["message"]

            # CRITICAL: Verify NO job was created in SQLite!
            active_job = incident_store.get_active_targeted_analysis_job()
            assert active_job is None

            import sqlite3
            with sqlite3.connect(incident_store.DB_PATH) as conn:
                count = conn.execute("SELECT COUNT(*) FROM targeted_analysis_jobs").fetchone()[0]
                assert count == 0
    finally:
        holding_lock.release()


def test_serialized_recovery_skips_when_worker_holds_lock():
    """Safety 3 & 7: recover_stale_jobs skips if a worker holds the adapter lock."""
    # Simulate a job that looks stale
    job_id = f"test-worker-locked-{uuid.uuid4()}"
    past_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "LiveWorkerAP",
        "channel": 6,
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing traffic",
        "created_at": past_iso,
        "updated_at": past_iso,
    })

    # Hold the lock as if worker is actively running
    worker_lock = AdapterProcessLock()
    assert worker_lock.acquire() is True

    try:
        with patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
             patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

            recovered = recover_stale_jobs(timeout_seconds=60.0)
            # Recovery must return empty list and NOT touch interfaces or restart scanner
            assert recovered == []
            mock_restore.assert_not_called()
            mock_start_scanner.assert_not_called()

        # Job must NOT have been marked failed because the worker was alive!
        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "CAPTURING"
    finally:
        worker_lock.release()


def test_adapter_interface_selection_from_list_of_dicts():
    """Safety 4: Handle read_adapter_status()['interfaces'] as list of dicts with no wlan0 fallback."""
    # 1. Adapter not available
    with patch("ml.targeted_analyzer.read_adapter_status", return_value={"available": False, "state": "error", "message": "No device"}):
        iface, err = select_valid_adapter()
        assert iface is None
        assert "No device" in err

    # 2. Empty interfaces list
    with patch("ml.targeted_analyzer.read_adapter_status", return_value={"available": True, "state": "ready", "interfaces": []}):
        iface, err = select_valid_adapter()
        assert iface is None
        assert "No wireless interfaces detected" in err

    # 3. Interfaces with non-wlan0 name selected without fallback
    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan_external_alpha", "mode": "managed", "channel": 1}
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status):
        iface, err = select_valid_adapter()
        assert err is None
        assert iface == "wlan_external_alpha"

    # 4. Specific requested interface not found
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status):
        iface, err = select_valid_adapter("wlan_nonexistent")
        assert iface is None
        assert "was not found among available" in err

    # 5. Specific requested interface found
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status):
        iface, err = select_valid_adapter("wlan_external_alpha")
        assert err is None
        assert iface == "wlan_external_alpha"


def test_scanner_stop_verification_failure_aborts():
    """Safety 5: If stop_scanner fails or scanner continues running, abort before monitor mode."""
    job_id = f"test-scanner-stop-fail-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": True}), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": False, "message": "Scanner lock stuck"}, 500)), \
         patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
        )

        # Monitor mode must NEVER be enabled!
        mock_enable.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "Failed to stop Wi-Fi scanner" in job["error_message"]


def test_channel_tuning_verification_failure_aborts():
    """Safety 5: If channel cannot be verified on monitor interface, abort before sniffing."""
    job_id = f"test-channel-verify-fail-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    mock_sniff = MagicMock()

    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=False):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=mock_sniff,
        )

        # Sniff must NEVER be called if channel verification fails!
        mock_sniff.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "Channel verification failed" in job["error_message"]


def test_cleanup_failure_persistence_and_no_scanner_restart():
    """Safety 6: Persist cleanup failure to SQLite and do NOT restart scanner if restoration fails."""
    job_id = f"test-cleanup-persist-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    with patch("ml.targeted_analyzer.read_scanner_status", side_effect=[{"running": True}, {"running": False}]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.restore_managed_mode", side_effect=RuntimeError("Hardware driver wedged")), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

        # Scanner must NOT be restarted because monitor restoration failed!
        mock_start_scanner.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Hardware driver wedged" in job["cleanup_error"]
    assert "Cleanup Failed" in job["phase"]

    # Verify status and result endpoints expose cleanup_status and cleanup_error
    res, code = get_targeted_analysis_result(job_id)
    assert code == 200
    assert res["cleanup_status"] == "CLEANUP_FAILED"
    assert "Hardware driver wedged" in res["cleanup_error"]


def test_global_capture_conflict_recheck_aborts():
    """Safety 5: Recheck global capture service before adapter takeover and abort if running."""
    job_id = f"test-capture-conflict-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": True}), \
         patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
        )

        mock_enable.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "Global packet capture service became active" in job["error_message"]


# -------------------------------------------------------------------------
# 9. Additional Regression Tests for Final Safety Corrections
# -------------------------------------------------------------------------

def test_cleanup_fails_when_interface_remains_in_monitor_mode():
    """Correction 1: Cleanup must fail and NOT start scanner if interface remains in monitor mode."""
    job_id = f"test-cleanup-verify-fail-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    # restore_managed_mode returns without error, BUT adapter status reports interface is still in monitor mode!
    mock_adapter_stuck_in_monitor = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "monitor", "channel": 6}
        ]
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": True}), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter_stuck_in_monitor), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

        # Scanner must NEVER be restarted because verification failed!
        mock_start_scanner.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Verification failed" in job["cleanup_error"]
    assert "expected 'managed'" in job["cleanup_error"]


def test_partial_monitor_mode_initialization_recovery():
    """Correction 2: When enable_monitor_mode raises mid-flight, cleanup inspects adapter and restores."""
    job_id = f"test-partial-init-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    # enable_monitor_mode raises, but wlan0mon vif was created by airmon-ng before raising
    mock_adapter_partial = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0mon", "mode": "monitor"},
            {"name": "wlan0", "mode": "unknown"},
        ]
    }
    mock_adapter_restored = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
        ]
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", side_effect=RuntimeError("airmon-ng crashed after creating vif")), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_adapter_status", side_effect=[mock_adapter_partial, mock_adapter_restored]), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
        )

        # Verify cleanup detected and restored the orphaned monitor interface wlan0mon
        mock_restore.assert_called_with("wlan0mon", original_interface="wlan0")

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "airmon-ng crashed after creating vif" in job["error_message"]
    assert job["cleanup_status"] == "RESTORED"


def test_crash_recovery_restricts_to_affected_adapter_only():
    """Correction 3: recover_stale_jobs restores only the affected adapter, not unrelated cards."""
    job_id = f"test-stale-restricted-{uuid.uuid4()}"
    past_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "monitor_interface": "wlan0mon",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing traffic",
        "scanner_was_running": 0,
        "created_at": past_iso,
        "updated_at": past_iso,
    })

    # System has wlan0mon AND an unrelated card wlan1mon
    mock_adapter_multi = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0mon", "mode": "monitor"},
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan1mon", "mode": "monitor"},  # UNRELATED adapter in monitor mode
        ]
    }
    mock_adapter_after = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan1mon", "mode": "monitor"},  # UNRELATED adapter remains untouched
        ]
    }

    with patch("ml.targeted_analyzer.read_adapter_status", side_effect=[mock_adapter_multi, mock_adapter_after]), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1

        # wlan0mon MUST be restored
        mock_restore.assert_called_once_with("wlan0mon", original_interface="wlan0")


def test_crash_recovery_persists_scanner_restart_failure():
    """Correction 4: recover_stale_jobs attempts scanner restart on recorded interface and persists errors."""
    job_id = f"test-stale-scanner-fail-{uuid.uuid4()}"
    past_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "monitor_interface": "wlan0mon",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing traffic",
        "scanner_was_running": 1,
        "created_at": past_iso,
        "updated_at": past_iso,
    })

    mock_adapter_before = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0mon", "mode": "monitor"},
        ]
    }
    mock_adapter_after = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
        ]
    }

    with patch("ml.targeted_analyzer.read_adapter_status", side_effect=[mock_adapter_before, mock_adapter_after]), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": False, "message": "Scanner service lock error"}, 500)) as mock_start_scanner:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        mock_start_scanner.assert_called_once_with(interface="wlan0")

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Scanner service lock error" in job["cleanup_error"]
    assert "Scanner Restart Failed" in job["phase"]


def test_select_valid_adapter_rejects_unsuitable_and_ambiguous_modes():
    """Correction 5: select_valid_adapter rejects unsuitable modes and ambiguous interfaces."""
    # 1. Reject master / AP mode
    mock_status_ap = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "master"}
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status_ap):
        iface, err = select_valid_adapter("wlan0")
        assert iface is None
        assert "not suitable for monitor-mode transition" in err

    # 2. Reject ambiguous (multiple matching entries)
    mock_status_ambiguous = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan0", "mode": "managed"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status_ambiguous):
        iface, err = select_valid_adapter("wlan0")
        assert iface is None
        assert "Ambiguous interface selection" in err


def test_scan_snapshot_freshness_detects_modification_during_read(tmp_path):
    """Correction 6: Detect modification during CSV reading and reject with consistency error."""
    csv_file = tmp_path / "wifi_scan_results.csv"
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["SSID", "BSSID", "Channel", "Frequency", "Signal", "Encryption"])
        writer.writerow(["TestOffice", TARGET_BSSID, "6", "2.437 GHz", "-45 dBm", "WPA2"])

    # Simulate path.stat() returning different mtime after read
    orig_stat = Path.stat
    call_count = 0

    def mock_stat(self, *args, **kwargs):
        nonlocal call_count
        res = orig_stat(self, *args, **kwargs)
        if self == csv_file:
            call_count += 1
            # Return modified mtime on every read to simulate rapid concurrent writing
            import os
            return os.stat_result((
                res.st_mode,
                res.st_ino,
                res.st_dev,
                res.st_nlink,
                res.st_uid,
                res.st_gid,
                res.st_size,
                res.st_atime,
                res.st_mtime + (call_count * 5.0),  # different mtime
                res.st_ctime,
            ))
        return res

    with patch.object(Path, "stat", mock_stat):
        net, err = get_network_from_fresh_scan(TARGET_BSSID, csv_path=csv_file)
        assert net is None
        assert "snapshot consistency check failed" in err


def test_thread_startup_failure_marks_job_failed_and_releases_lock(tmp_path):
    """Correction 7: If thread.start() raises, update job to FAILED, release lock, and return 500."""
    csv_file = tmp_path / "wifi_scan_results.csv"
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["SSID", "BSSID", "Channel", "Frequency", "Signal", "Encryption"])
        writer.writerow(["MyAP", TARGET_BSSID, "6", "2.437 GHz", "-50 dBm", "WPA2"])

    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    with patch("ml.targeted_analyzer.SCAN_RESULTS_CSV", csv_file), \
         patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("threading.Thread.start", side_effect=RuntimeError("Cannot allocate thread memory")):

        resp, code = start_targeted_analysis(TARGET_BSSID, csv_path=csv_file)
        assert code == 500
        assert resp["ok"] is False
        assert "Cannot allocate thread memory" in resp["message"]

    # Verify job in SQLite was marked FAILED with cleanup_status NOT_REQUIRED, NOT left in STARTING!
    active_job = incident_store.get_active_targeted_analysis_job()
    assert active_job is None

    import sqlite3
    with sqlite3.connect(incident_store.DB_PATH) as conn:
        row = conn.execute("SELECT status, cleanup_status, phase FROM targeted_analysis_jobs").fetchone()
        assert row is not None
        assert row[0] == "FAILED"
        assert row[1] == "NOT_REQUIRED"
        assert "Thread Startup Error" in row[2]

    # Verify adapter lock was released and can be acquired immediately
    test_lock = AdapterProcessLock()
    assert test_lock.acquire() is True
    test_lock.release()


# -------------------------------------------------------------------------
# 10. Specific Tests for Final Safety Corrections
# -------------------------------------------------------------------------

def test_crash_recovery_rejects_stale_job_with_missing_interface_identity():
    """Requirement 1: Stale job lacking interface identity is marked CLEANUP_FAILED and scanner is not restarted."""
    job_id = f"test-stale-no-iface-{uuid.uuid4()}"
    past_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        # Intentionally missing "interface"
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing traffic",
        "scanner_was_running": 1,
        "created_at": past_iso,
        "updated_at": past_iso,
    })

    with patch("ml.targeted_analyzer.read_adapter_status") as mock_adapter, \
         patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        # Scanner must NOT be restarted!
        mock_start_scanner.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert job["phase"] == "Recovery Failed"
    assert "lacks recorded original interface identity" in job["cleanup_error"]


def test_scanner_restart_fails_when_running_on_wrong_interface():
    """Requirement 2: Normal worker cleanup persists CLEANUP_FAILED if scanner resumes on wrong interface."""
    job_id = f"test-scanner-wrong-iface-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    # Scanner reports running on wlan1mon instead of wlan0/wlan0mon!
    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True, "interface": "wlan0mon"},  # pre-run
             {"running": False},  # stop confirmation
             {"running": True, "interface": "wlan1mon"}  # resumed on WRONG interface
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "unexpected interface 'wlan1mon'" in job["cleanup_error"]


def test_scanner_restart_fails_when_interface_missing_from_status():
    """Requirement 2: Normal worker cleanup persists CLEANUP_FAILED if scanner interface is missing from status."""
    job_id = f"test-scanner-missing-iface-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    # Scanner reports running but interface is None
    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True, "interface": "wlan0mon"},  # pre-run
             {"running": False},  # stop confirmation
         ] + [{"running": True, "interface": None, "progress": {}}] * 50), \
         patch("ml.targeted_analyzer.DEFAULT_SCANNER_VERIFY_TIMEOUT", 0.05), \
         patch("ml.targeted_analyzer.DEFAULT_SCANNER_POLL_INTERVAL", 0.01), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "active scanning interface could not be verified" in job["cleanup_error"]


def test_enable_monitor_mode_exception_with_monitor_interface_restores():
    """Requirement 3: When enable_monitor_mode raises with exc.monitor_interface, restore that interface."""
    job_id = f"test-enable-exc-iface-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    exc = RuntimeError("airmon-ng failed at verification")
    exc.monitor_interface = "wlan0mon_custom"
    exc.monitor_mode_cleaned = False

    mock_adapter_post = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", side_effect=exc), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter_post), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
        )

        # Must restore the actual interface reported on the exception!
        mock_restore.assert_called_once_with("wlan0mon_custom", original_interface="wlan0")

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert job["cleanup_status"] == "RESTORED"


def test_enable_monitor_mode_exception_with_monitor_mode_cleaned_skips_redundant_restore():
    """Requirement 3: When enable_monitor_mode already cleaned monitor mode, skip redundant restore."""
    job_id = f"test-enable-cleaned-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 1.0,
    })

    exc = RuntimeError("airmon-ng start failed, cleaned up internally")
    exc.monitor_interface = "wlan0mon"
    exc.monitor_mode_cleaned = True

    mock_adapter_post = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", side_effect=exc), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter_post), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
        )

        # Redundant restore_managed_mode should NOT be called!
        mock_restore.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert job["cleanup_status"] == "RESTORED"


def test_select_valid_adapter_rejects_unknown_mode():
    """Requirement 4: Mode 'unknown' is NOT accepted as monitor-capable."""
    mock_status_unknown = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "unknown"}
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status_unknown):
        # Explicit request
        iface, err = select_valid_adapter("wlan0")
        assert iface is None
        assert "mode 'unknown'" in err
        assert "cannot establish monitor-mode capability" in err

        # Auto selection
        iface_auto, err_auto = select_valid_adapter()
        assert iface_auto is None
        assert "cannot establish monitor-mode capability" in err_auto


def test_select_valid_adapter_rejects_multiple_ambiguous_candidates():
    """Requirement 4: When multiple monitor-capable adapters exist, do not silently pick first."""
    mock_status_multi = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan1", "mode": "managed"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status_multi):
        iface, err = select_valid_adapter()
        assert iface is None
        assert "Multiple monitor-capable wireless interfaces detected" in err
        assert "please specify which interface to analyze" in err


def test_select_valid_adapter_resolves_monitor_vif_to_base_managed():
    """Safety 1: Resolves existing monitor VIF (wlan0mon) to verified physical managed adapter (wlan0)."""
    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan0mon", "mode": "monitor"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status):
        # 1. Explicit request for wlan0mon resolves to wlan0
        iface, err = select_valid_adapter("wlan0mon")
        assert err is None
        assert iface == "wlan0"

        # 2. Auto selection with wlan0 (managed) and wlan0mon (monitor) resolves to wlan0
        iface_auto, err_auto = select_valid_adapter()
        assert err_auto is None
        assert iface_auto == "wlan0"


def test_select_valid_adapter_rejects_monitor_vif_when_base_missing_or_not_managed():
    """Safety 1: Rejects monitor VIF if underlying physical adapter is missing or not managed."""
    # 1. Base interface missing
    mock_status_no_base = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0mon", "mode": "monitor"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status_no_base):
        iface, err = select_valid_adapter("wlan0mon")
        assert iface is None
        assert "underlying physical adapter 'wlan0' was not detected" in err

    # 2. Base interface exists but is in monitor mode (not managed)
    mock_status_base_mon = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "monitor"},
            {"name": "wlan0mon", "mode": "monitor"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status_base_mon):
        iface, err = select_valid_adapter("wlan0mon")
        assert iface is None
        assert "expected 'managed'" in err

    # 3. Base interface wlan0 in monitor mode with no separate virtual interface
    with patch("ml.targeted_analyzer.read_adapter_status", return_value={"available": True, "state": "ready", "interfaces": [{"name": "wlan0", "mode": "monitor"}]}):
        iface, err = select_valid_adapter("wlan0")
        assert iface is None
        assert "does not follow the standard virtual monitor naming pattern" in err


def test_is_derived_monitor_vif_strict_matching():
    """Safety 2: Strictly matches {orig}mon or {orig}mon<digits> and rejects unrelated prefix sharing."""
    assert is_derived_monitor_vif("wlan0", "wlan0mon") is True
    assert is_derived_monitor_vif("wlan0", "wlan0mon0") is True
    assert is_derived_monitor_vif("wlan0", "wlan0mon12") is True

    # Negative matches - unrelated prefix sharing
    assert is_derived_monitor_vif("wlan0", "wlan01mon") is False
    assert is_derived_monitor_vif("wlan0", "wlan00mon") is False
    assert is_derived_monitor_vif("wlan0", "wlan0") is False
    assert is_derived_monitor_vif("wlan0", "wlan0_guest") is False
    assert is_derived_monitor_vif("wlan0", "wlan0mon_other") is False
    assert is_derived_monitor_vif("", "wlan0mon") is False
    assert is_derived_monitor_vif("wlan0", "") is False


def test_verify_scanner_running_on_interface_rejects_unrelated_prefix_sharing_interface():
    """Safety 2: verify_scanner_running_on_interface rejects wlan01mon when wlan0 expected."""
    mock_scanner_status = {
        "running": True,
        "interface": "wlan01mon"
    }
    with patch("ml.targeted_analyzer.read_scanner_status", return_value=mock_scanner_status):
        ok, err = verify_scanner_running_on_interface("wlan0")
        assert ok is False
        assert "Scanner resumed running on unexpected interface 'wlan01mon'" in err

    # Success when matching exact or derived
    mock_scanner_ok = {
        "running": True,
        "interface": "wlan0mon"
    }
    with patch("ml.targeted_analyzer.read_scanner_status", return_value=mock_scanner_ok):
        ok, err = verify_scanner_running_on_interface("wlan0")
        assert ok is True
        assert err is None


def test_worker_cleanup_guarantees_lock_release_on_adapter_status_exception():
    """Safety 3: Even if read_adapter_status raises in worker cleanup, lock is guaranteed to be released."""
    job_id = f"test-lock-rel-status-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
        "status": "STARTING",
        "phase": "Starting",
    })

    lock = AdapterProcessLock()
    assert lock.acquire() is True

    # Make read_adapter_status raise an unhandled exception during cleanup
    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.enable_monitor_mode", side_effect=RuntimeError("Enable failed")), \
         patch("ml.targeted_analyzer.read_adapter_status", side_effect=RuntimeError("Hardware bus faulted")):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            lock=lock,
        )

    # Lock must be released! Another acquire must succeed.
    new_lock = AdapterProcessLock()
    acquired = new_lock.acquire()
    assert acquired is True
    new_lock.release()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"


def test_worker_cleanup_guarantees_lock_release_on_sqlite_update_exception():
    """Safety 3: Even if update_targeted_analysis_job raises in worker cleanup, lock is guaranteed to be released."""
    job_id = f"test-lock-rel-sql-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
        "status": "STARTING",
        "phase": "Starting",
    })

    lock = AdapterProcessLock()
    assert lock.acquire() is True

    orig_update = update_targeted_analysis_job
    sqlite_error_raised = False

    def flaky_update(aid, updates):
        nonlocal sqlite_error_raised
        if "cleanup_status" in updates:
            sqlite_error_raised = True
            raise sqlite3.OperationalError("database is locked")
        return orig_update(aid, updates)

    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.enable_monitor_mode", side_effect=RuntimeError("Enable failed")), \
         patch("ml.targeted_analyzer.update_targeted_analysis_job", side_effect=flaky_update):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            lock=lock,
        )

    # Verify sqlite3.OperationalError was actually raised and caught by cleanup handler
    assert sqlite_error_raised is True

    # Lock must be released!
    new_lock = AdapterProcessLock()
    acquired = new_lock.acquire()
    assert acquired is True
    new_lock.release()


def test_recover_stale_jobs_conflicting_scanner_interfaces_marks_both_failed():
    """Safety 4: Multiple stale jobs with conflicting scanner interfaces are marked CLEANUP_FAILED."""
    job_id_1 = f"test-stale-conf-1-{uuid.uuid4()}"
    job_id_2 = f"test-stale-conf-2-{uuid.uuid4()}"

    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id_1,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice1",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })
    create_targeted_analysis_job({
        "analysis_id": job_id_2,
        "bssid": OTHER_BSSID,
        "ssid": "TestOffice2",
        "channel": 1,
        "interface": "wlan1",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan1", "mode": "managed"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 2

        # start_scanner should NOT be called due to conflict
        mock_start.assert_not_called()

        job1 = get_targeted_analysis_job(job_id_1)
        job2 = get_targeted_analysis_job(job_id_2)

        assert job1["cleanup_status"] == "CLEANUP_FAILED"
        assert "Conflicting multi-interface scanner restart" in job1["cleanup_error"]

        assert job2["cleanup_status"] == "CLEANUP_FAILED"
        assert "Conflicting multi-interface scanner restart" in job2["cleanup_error"]


def test_recover_stale_jobs_skips_unrelated_prefix_sharing_mon_interface():
    """Safety 2 & 4: Stale job on wlan0 ignores wlan01mon during recovery."""
    job_id = f"test-stale-prefix-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 0,
        "created_at": old_time,
        "updated_at": old_time,
    })

    # wlan0 is managed; wlan01mon exists in monitor mode (unrelated to wlan0)
    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan01mon", "mode": "monitor"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1

        # restore_managed_mode should NOT be called on wlan01mon!
        mock_restore.assert_not_called()

        job = get_targeted_analysis_job(job_id)
        assert job["cleanup_status"] == "RESTORED"


def test_cleanup_restores_known_monitor_when_preliminary_adapter_status_raises():
    """Regression 1: If preliminary read_adapter_status raises, known monitor interface is still passed to restore_managed_mode, and lock is released."""
    job_id = f"test-pre-status-raise-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
        "status": "STARTING",
        "phase": "Starting",
    })

    lock = AdapterProcessLock()
    assert lock.acquire() is True

    mock_adapter_post = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    # read_adapter_status raises on first (preliminary) call, succeeds on second (post-restoration) call
    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
         patch("ml.targeted_analyzer.read_adapter_status", side_effect=[RuntimeError("Preliminary status bus error"), mock_adapter_post]):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
            lock=lock,
        )

        # The known monitor interface "wlan0mon" must still be passed to restore_managed_mode!
        mock_restore.assert_called_once_with("wlan0mon", original_interface="wlan0")

    # Lock must be released!
    new_lock = AdapterProcessLock()
    acquired = new_lock.acquire()
    assert acquired is True
    new_lock.release()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "RESTORED"


def test_cleanup_restores_monitor_from_exception_when_preliminary_status_raises():
    """Regression 1b: If enable_monitor_mode raises with exc.monitor_interface and preliminary read_adapter_status raises, monitor is still passed to restore_managed_mode."""
    job_id = f"test-pre-status-exc-iface-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
        "status": "STARTING",
        "phase": "Starting",
    })

    lock = AdapterProcessLock()
    assert lock.acquire() is True

    exc = RuntimeError("airmon-ng failed at verification")
    exc.monitor_interface = "wlan0mon_custom"
    exc.monitor_mode_cleaned = False

    mock_adapter_post = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.enable_monitor_mode", side_effect=exc), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
         patch("ml.targeted_analyzer.read_adapter_status", side_effect=[RuntimeError("Preliminary status bus error"), mock_adapter_post]):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            lock=lock,
        )

        mock_restore.assert_called_once_with("wlan0mon_custom", original_interface="wlan0")

    new_lock = AdapterProcessLock()
    acquired = new_lock.acquire()
    assert acquired is True
    new_lock.release()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert job["cleanup_status"] == "RESTORED"


def test_cleanup_marked_failed_and_scanner_not_restarted_when_post_verification_raises():
    """Regression 2: Restoration succeeds but post-restoration adapter verification raises; cleanup is marked CLEANUP_FAILED, scanner is not restarted, and lock is released."""
    job_id = f"test-post-status-raise-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
        "status": "STARTING",
        "phase": "Starting",
    })

    lock = AdapterProcessLock()
    assert lock.acquire() is True

    mock_adapter_pre = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed", "channel": 6}
        ]
    }

    # Scanner was running before task
    # Preliminary read_adapter_status succeeds
    # Post-restoration read_adapter_status raises
    with patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True, "interface": "wlan0mon"},  # pre-run check
             {"running": False},  # stop confirmation
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner, \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
         patch("ml.targeted_analyzer.read_adapter_status", side_effect=[mock_adapter_pre, RuntimeError("Post-restoration verification hardware fault")]):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
            lock=lock,
        )

        # Restoration succeeded
        mock_restore.assert_called_once_with("wlan0mon", original_interface="wlan0")
        # Scanner must NOT be restarted because post-restoration verification failed!
        mock_start_scanner.assert_not_called()

    # Lock must be released!
    new_lock = AdapterProcessLock()
    acquired = new_lock.acquire()
    assert acquired is True
    new_lock.release()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Post-restoration adapter verification failed" in job["cleanup_error"]


def test_recover_stale_jobs_does_not_restore_managed_interface_ending_in_mon():
    """Regression: An interface whose name ends in 'mon' but is reported in managed mode must not be passed to restore_managed_mode."""
    job_id = f"test-stale-managed-mon-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "monitor_interface": "wlan0mon",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 0,
        "created_at": old_time,
        "updated_at": old_time,
    })

    # wlan0 is managed; wlan0mon also exists but is reported in MANAGED mode (not monitor)
    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan0mon", "mode": "managed"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1

        # restore_managed_mode must NOT be called on wlan0mon since its reported mode is managed!
        mock_restore.assert_not_called()

        job = get_targeted_analysis_job(job_id)
        assert job["cleanup_status"] == "RESTORED"


def test_recover_stale_jobs_restores_derived_monitor_vif_in_monitor_mode():
    """Regression: A correctly identified derived monitor VIF in monitor mode must still be restored."""
    job_id = f"test-stale-derived-mon-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    # Job has original interface recorded, but no explicit monitor_interface recorded
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "monitor_interface": None,
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 0,
        "created_at": old_time,
        "updated_at": old_time,
    })

    mock_status_before = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan0mon", "mode": "monitor"},  # strictly derived monitor VIF in monitor mode
        ]
    }
    mock_status_after = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
        ]
    }
    with patch("ml.targeted_analyzer.read_adapter_status", side_effect=[mock_status_before, mock_status_after]), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1

        # restore_managed_mode must be called for derived monitor VIF in monitor mode
        mock_restore.assert_called_once_with("wlan0mon", original_interface="wlan0")

        job = get_targeted_analysis_job(job_id)
        assert job["cleanup_status"] == "RESTORED"


def test_exactly_one_select_valid_adapter_definition_remains():
    """Regression: Exactly one select_valid_adapter() definition remains in backend/ml/targeted_analyzer.py."""
    import ast
    import ml.targeted_analyzer as ta

    file_path = Path(ta.__file__)
    with open(file_path, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=str(file_path))

    defs = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "select_valid_adapter"
    ]
    assert len(defs) == 1, f"Expected exactly 1 definition of select_valid_adapter, found {len(defs)}"


def test_verify_scanner_running_on_interface_several_polling_intervals():
    """Scanner startup takes several polling intervals before becoming active."""
    status_seq = [
        {"running": False},
        {"running": False},
        {"running": True, "interface": "wlan0"},
    ]
    with patch("ml.targeted_analyzer.read_scanner_status", side_effect=status_seq):
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=2.0, poll_interval=0.01)
        assert ok is True
        assert err is None


def test_worker_cleanup_scanner_delayed_startup_succeeds():
    """Worker cleanup verifies scanner restart when scanner takes several polling intervals to activate."""
    job_id = f"test-scanner-delayed-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
        "status": "STARTING",
        "phase": "Starting",
    })
    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed", "channel": 6}],
    }
    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True, "interface": "wlan0mon"},  # pre-run check
             {"running": False},  # stop confirmation
             {"running": False},  # poll interval 1
             {"running": False},  # poll interval 2
             {"running": True, "interface": "wlan0mon"},  # poll interval 3: active
         ]), \
         patch("ml.targeted_analyzer.DEFAULT_SCANNER_VERIFY_TIMEOUT", 2.0), \
         patch("ml.targeted_analyzer.DEFAULT_SCANNER_POLL_INTERVAL", 0.01), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "RESTORED"
    assert job["cleanup_error"] is None


def test_verify_scanner_running_on_interface_times_out():
    """verify_scanner_running_on_interface times out if scanner never enters running state."""
    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}):
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=0.05, poll_interval=0.01)
        assert ok is False
        assert "did not enter running state" in err
        assert "timeout" in err


def test_worker_cleanup_scanner_startup_timeout_persists_cleanup_failed():
    """Worker cleanup records CLEANUP_FAILED when scanner startup verification times out."""
    job_id = f"test-scanner-timeout-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
        "status": "STARTING",
        "phase": "Starting",
    })
    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed", "channel": 6}],
    }
    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True, "interface": "wlan0mon"},  # pre-run check
             {"running": False},  # stop confirmation
         ] + [{"running": False}] * 50), \
         patch("ml.targeted_analyzer.DEFAULT_SCANNER_VERIFY_TIMEOUT", 0.05), \
         patch("ml.targeted_analyzer.DEFAULT_SCANNER_POLL_INTERVAL", 0.01), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "did not enter running state" in job["cleanup_error"]


def test_verify_scanner_running_on_unexpected_interface_fails_immediately():
    """verify_scanner_running_on_interface immediately rejects an unexpected interface."""
    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": True, "interface": "wlan2mon"}):
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=5.0, poll_interval=0.1)
        assert ok is False
        assert "unexpected interface 'wlan2mon'" in err


def test_recover_stale_jobs_initial_adapter_inspection_raises_exception():
    """Initial read_adapter_status exception in recover_stale_jobs marks jobs CLEANUP_FAILED, skips restart, and releases lock."""
    job_id = f"test-stale-init-inspect-err-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "monitor_interface": "wlan0mon",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    with patch("ml.targeted_analyzer.read_adapter_status", side_effect=RuntimeError("Bus power failure during adapter inspection")), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
         patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "Initial adapter inspection error during recovery" in recovered[0]["cleanup_error"]
        assert "Bus power failure" in recovered[0]["cleanup_error"]

        mock_restore.assert_not_called()
        mock_start_scanner.assert_not_called()

    # Lock must be released!
    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()



    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Initial adapter inspection error during recovery" in job["cleanup_error"]


def test_start_targeted_analysis_rejects_invalid_capture_durations():
    """start_targeted_analysis rejects zero, negative, non-finite, and excessive durations with HTTP 400."""
    invalid_durations = [
        0,
        0.0,
        -1,
        -10.5,
        float("inf"),
        float("-inf"),
        float("nan"),
        300.1,  # exceeds MAX_ANALYSIS_DURATION (300.0)
        1000.0,
        True,   # boolean True
        False,  # boolean False
    ]

    for val in invalid_durations:
        resp, code = start_targeted_analysis(TARGET_BSSID, duration_seconds=val)
        assert code == 400, f"Expected 400 for duration_seconds={val!r}, got {code}: {resp}"
        assert resp["ok"] is False
        assert "Invalid duration_seconds" in resp["message"]


def test_start_targeted_analysis_rejects_invalid_packet_thresholds():
    """start_targeted_analysis rejects zero, negative, non-integer, and boolean packet thresholds with HTTP 400."""
    invalid_thresholds = [
        0,
        -1,
        -50,
        15.5,   # float non-integer
        0.5,
        "15",   # string
        True,   # boolean True
        False,  # boolean False
    ]

    for val in invalid_thresholds:
        resp, code = start_targeted_analysis(TARGET_BSSID, min_packets_threshold=val)
        assert code == 400, f"Expected 400 for min_packets_threshold={val!r}, got {code}: {resp}"
        assert resp["ok"] is False
        assert "Invalid min_packets_threshold" in resp["message"]


def test_start_targeted_analysis_invalid_inputs_do_not_create_jobs_or_acquire_lock():
    """Invalid duration and threshold inputs return 400 before lock acquisition or SQLite job creation."""
    # First test invalid duration
    resp, code = start_targeted_analysis(TARGET_BSSID, duration_seconds=-5.0)
    assert code == 400
    assert incident_store.get_active_targeted_analysis_job() is None

    # Verify adapter lock was not acquired and remains free
    lock = AdapterProcessLock()
    assert lock.acquire() is True
    lock.release()

    # Next test invalid threshold
    resp, code = start_targeted_analysis(TARGET_BSSID, min_packets_threshold=0)
    assert code == 400
    assert incident_store.get_active_targeted_analysis_job() is None

    # Verify adapter lock was not acquired and remains free
    assert lock.acquire() is True
    lock.release()

    # Next test boolean inputs
    resp, code = start_targeted_analysis(TARGET_BSSID, duration_seconds=True)
    assert code == 400
    assert incident_store.get_active_targeted_analysis_job() is None
    assert lock.acquire() is True
    lock.release()

    resp, code = start_targeted_analysis(TARGET_BSSID, min_packets_threshold=True)
    assert code == 400
    assert incident_store.get_active_targeted_analysis_job() is None
    assert lock.acquire() is True
    lock.release()


def test_start_targeted_analysis_rejects_non_string_and_malformed_bssid():
    """start_targeted_analysis checks isinstance(bssid, str) before stripping and rejects non-strings and malformed BSSIDs with 400."""
    invalid_bssids = [
        None,
        12345,
        ["00:11:22:33:44:55"],
        {"bssid": "00:11:22:33:44:55"},
        "",
        "   ",
        "invalid-bssid",
        "00:11:22:33:44",
        "00:11:22:33:44:55:66",
    ]

    for val in invalid_bssids:
        resp, code = start_targeted_analysis(val)
        assert code == 400, f"Expected 400 for bssid={val!r}, got {code}: {resp}"
        assert resp["ok"] is False
        assert "Invalid BSSID format" in resp["message"]
        assert incident_store.get_active_targeted_analysis_job() is None

        # Lock was not acquired
        lock = AdapterProcessLock()
        assert lock.acquire() is True
        lock.release()


def test_verify_scanner_running_on_interface_invalid_expected_interface():
    """verify_scanner_running_on_interface returns failure if expected interface is None, non-string, or empty."""
    for invalid_iface in [None, "", "   ", 123]:
        ok, err = verify_scanner_running_on_interface(invalid_iface)
        assert ok is False
        assert "expected interface identity is missing" in err


def test_recover_stale_jobs_scanner_status_inspection_raises_exception():
    """Scanner status inspection exception in recover_stale_jobs sets CLEANUP_FAILED, records error, and releases lock."""
    job_id = f"test-stale-scanner-status-err-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
        ],
    }

    # read_adapter_status succeeds (managed mode verified), but read_scanner_status raises
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=RuntimeError("Scanner status socket unreachable")), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "Scanner status inspection exception on wlan0" in recovered[0]["cleanup_error"]
        assert "Scanner status socket unreachable" in recovered[0]["cleanup_error"]

        mock_start_scanner.assert_not_called()

    # Lock must be released!
    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Scanner status inspection exception" in job["cleanup_error"]


def test_recover_stale_jobs_scanner_status_invalid_return_type():
    """Non-dict return from read_scanner_status in recover_stale_jobs is an inspection failure, fails recovery, and does not start scanner."""
    for invalid_val in [None, "running", 123, []]:
        job_id = f"test-stale-scanner-invalid-type-{uuid.uuid4()}"
        old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "interface": "wlan0",
            "duration_seconds": 10.0,
            "status": "CAPTURING",
            "phase": "Capturing",
            "scanner_was_running": 1,
            "created_at": old_time,
            "updated_at": old_time,
        })

        mock_status = {
            "available": True,
            "state": "ready",
            "interfaces": [
                {"name": "wlan0", "mode": "managed"},
            ],
        }

        with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
             patch("ml.targeted_analyzer.read_scanner_status", return_value=invalid_val), \
             patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

            recovered = recover_stale_jobs(timeout_seconds=60.0)
            assert len(recovered) == 1
            assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
            assert "Invalid scanner status format on wlan0" in recovered[0]["cleanup_error"]

            mock_start_scanner.assert_not_called()

        # Lock must be released!
        new_lock = AdapterProcessLock()
        assert new_lock.acquire() is True
        new_lock.release()

        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "FAILED"
        assert job["cleanup_status"] == "CLEANUP_FAILED"
        assert "Invalid scanner status format" in job["cleanup_error"]


def test_recover_stale_jobs_successful_scanner_restart():
    """Successful restart and verification on expected interface restores job cleanly and releases lock."""
    job_id = f"test-stale-scanner-success-restart-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
        ],
    }

    mock_running_status = {"running": True, "interface": "wlan0"}
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[{"running": False}, mock_running_status]), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)) as mock_start_scanner:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "RESTORED"
        assert recovered[0]["cleanup_error"] is None

        mock_start_scanner.assert_called_once_with(interface="wlan0")

    # Lock must be released!
    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()


















def test_verify_scanner_running_on_interface_handles_invalid_status_types():
    """verify_scanner_running_on_interface safely handles non-dict scanner status returns without raising AttributeError."""
    for invalid_status in [None, "running", 123, []]:
        with patch("ml.targeted_analyzer.read_scanner_status", return_value=invalid_status):
            ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=0.05, poll_interval=0.01)
            assert ok is False
            assert "could not be verified" in err
            assert "timeout" in err


def test_verify_scanner_running_on_interface_handles_status_exceptions():
    """verify_scanner_running_on_interface catches status read exceptions without crashing and times out safely."""
    with patch("ml.targeted_analyzer.read_scanner_status", side_effect=RuntimeError("Status file read error")):
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=0.05, poll_interval=0.01)
        assert ok is False
        assert "could not be verified" in err
        assert "timeout" in err


def test_verify_scanner_running_on_interface_explicit_running_true_expected():
    """verify_scanner_running_on_interface succeeds when running is True on expected interface or derived monitor vif."""
    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": True, "interface": "wlan0"}):
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=1.0, poll_interval=0.01)
        assert ok is True
        assert err is None

    # Fallback to progress.interface
    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": True, "progress": {"interface": "wlan0mon"}}):
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=1.0, poll_interval=0.01)
        assert ok is True
        assert err is None


def test_verify_scanner_running_on_interface_running_true_missing_interface():
    """verify_scanner_running_on_interface continues polling and times out if running is True but interface is missing."""
    with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": True, "interface": None, "progress": {}}):
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=0.05, poll_interval=0.01)
        assert ok is False
        assert "active scanning interface could not be verified" in err
        assert "timeout" in err


def test_verify_scanner_running_on_interface_non_boolean_running_values():
    """verify_scanner_running_on_interface treats non-boolean running indicators (e.g. 'false', 1) as unknown."""
    for invalid_running in ["false", "true", 1, 0]:
        with patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": invalid_running, "interface": "wlan0"}):
            ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=0.05, poll_interval=0.01)
            assert ok is False
            assert "could not be verified" in err
            assert "Invalid running indicator" in err


def test_verify_scanner_running_on_interface_one_status_read_per_iteration():
    """verify_scanner_running_on_interface calls read_scanner_status exactly once per polling iteration."""
    status_seq = [
        {"running": False},
        {"running": False},
        {"running": True, "interface": "wlan0"},
    ]
    with patch("ml.targeted_analyzer.read_scanner_status", side_effect=status_seq) as mock_read:
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=1.0, poll_interval=0.01)
        assert ok is True
        assert err is None
        assert mock_read.call_count == 3


def test_verify_scanner_running_on_interface_invalid_timeout_and_interval():
    """verify_scanner_running_on_interface rejects invalid, non-finite, negative, or boolean timeout and poll_interval values."""
    invalid_timeouts = [True, False, None, "5", -1.0, 0, 0.0, float("nan"), float("inf"), float("-inf")]
    for to in invalid_timeouts:
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=to, poll_interval=0.01)
        assert ok is False
        assert "Invalid timeout_seconds" in err

    invalid_intervals = [True, False, None, "0.1", -0.5, 0, 0.0, float("nan"), float("inf"), float("-inf")]
    for pi in invalid_intervals:
        ok, err = verify_scanner_running_on_interface("wlan0", timeout_seconds=1.0, poll_interval=pi)
        assert ok is False
        assert "Invalid poll_interval" in err


def test_recover_stale_jobs_duplicate_restart_prevention_when_already_running():
    """recover_stale_jobs does not call start_scanner if scanner is already running on the expected interface."""
    job_id = f"test-stale-no-dup-restart-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
        ],
    }

    mock_running_status = {"running": True, "interface": "wlan0"}
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value=mock_running_status), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "RESTORED"
        assert recovered[0]["cleanup_error"] is None

        # start_scanner must NOT be called because scanner was already running!
        mock_start_scanner.assert_not_called()

    # Lock must be released!
    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()




















def test_recover_stale_jobs_unexpected_scanner_interface_fails_cleanup():
    """recover_stale_jobs records CLEANUP_FAILED if scanner resumes on an unexpected interface."""
    job_id = f"test-stale-unexpected-iface-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
        ],
    }

    # read_scanner_status initially reports stopped, start_scanner accepts, but scanner is on wlan2mon
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": False},
             {"running": True, "interface": "wlan2mon"}
         ]), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)):

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "unexpected interface 'wlan2mon'" in recovered[0]["cleanup_error"]

    # Lock must be released!
    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()


















def test_recover_stale_jobs_invalid_adapter_status_fails_cleanup():
    """Initial or post-restoration non-dict or malformed adapter status fails recovery, does not restart scanner, and releases lock."""
    # Subtest 1: Initial inspection returns None
    job_id1 = f"test-stale-initial-adapter-none-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id1,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    with patch("ml.targeted_analyzer.read_adapter_status", return_value=None), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:
        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "Initial adapter inspection unavailable" in recovered[0]["cleanup_error"]
        mock_start.assert_not_called()

    lock1 = AdapterProcessLock()
    assert lock1.acquire() is True
    lock1.release()

    # Subtest 2: Post-restoration inspection returns non-list interfaces
    job_id2 = f"test-stale-post-adapter-bad-ifaces-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id2,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    initial_status = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0mon", "mode": "monitor"}],
    }
    post_bad_status = {
        "available": True,
        "state": "ready",
        "interfaces": "not-a-list",
    }
    with patch("ml.targeted_analyzer.read_adapter_status", side_effect=[initial_status, post_bad_status]), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:
        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "Post-restoration adapter inspection returned invalid interfaces list" in recovered[0]["cleanup_error"]
        mock_start.assert_not_called()

    lock2 = AdapterProcessLock()
    assert lock2.acquire() is True
    lock2.release()


def test_select_valid_adapter_invalid_status_types():
    """select_valid_adapter handles None, non-dict, or non-list interfaces gracefully without exceptions."""
    for invalid_val in [None, "ready", 123, []]:
        with patch("ml.targeted_analyzer.read_adapter_status", return_value=invalid_val):
            iface, err = select_valid_adapter("wlan0")
            assert iface is None
            assert "Wireless adapter is not available or not ready" in err

    bad_interfaces_status = {
        "available": True,
        "state": "ready",
        "interfaces": "invalid_interfaces_format",
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=bad_interfaces_status):
        iface, err = select_valid_adapter("wlan0")
        assert iface is None
        assert "No wireless interfaces detected by system" in err


def test_recover_stale_jobs_scanner_missing_running_key_fails_and_does_not_start():
    """Missing 'running' key in scanner status is treated as ambiguous, does not restart scanner, records CLEANUP_FAILED, and releases lock."""
    job_id = f"test-stale-scanner-missing-running-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }

    # Missing 'running' key in scanner status
    mock_scanner_status = {"interface": "wlan0", "pid": 1234}
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value=mock_scanner_status), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:
        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "Ambiguous scanner running state" in recovered[0]["cleanup_error"]
        mock_start.assert_not_called()

    lock = AdapterProcessLock()
    assert lock.acquire() is True
    lock.release()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Ambiguous scanner running state" in job["cleanup_error"]


def test_recover_stale_jobs_ambiguous_running_values_prevent_scanner_start():
    """Ambiguous running values (None, 0, 1, 'false', 'true') do not start scanner, record CLEANUP_FAILED, and release lock."""
    mock_status = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }

    for invalid_val in [None, 0, 1, "false", "true"]:
        job_id = f"test-stale-ambiguous-running-{invalid_val}-{uuid.uuid4()}"
        old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "interface": "wlan0",
            "duration_seconds": 10.0,
            "status": "CAPTURING",
            "phase": "Capturing",
            "scanner_was_running": 1,
            "created_at": old_time,
            "updated_at": old_time,
        })

        with patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_status), \
             patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": invalid_val, "interface": "wlan0"}), \
             patch("ml.targeted_analyzer.start_scanner") as mock_start:
            recovered = recover_stale_jobs(timeout_seconds=60.0)
            assert len(recovered) == 1
            assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
            assert "Ambiguous scanner running state" in recovered[0]["cleanup_error"]
            mock_start.assert_not_called()

        lock = AdapterProcessLock()
        assert lock.acquire() is True
        lock.release()

        job = get_targeted_analysis_job(job_id)
        assert job["cleanup_status"] == "CLEANUP_FAILED"
        assert "Ambiguous scanner running state" in job["cleanup_error"]


def test_recover_stale_jobs_string_available_rejected():
    """adapter_status with available='false' or non-True is rejected as unavailable, does not start scanner, and releases lock."""
    job_id = f"test-stale-str-avail-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    bad_adapter = {
        "available": "false",
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
        "message": "Adapter is unverified string flag",
    }
    with patch("ml.targeted_analyzer.read_adapter_status", return_value=bad_adapter), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:
        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "Initial adapter inspection unavailable" in recovered[0]["cleanup_error"]
        mock_start.assert_not_called()

    lock = AdapterProcessLock()
    assert lock.acquire() is True
    lock.release()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Initial adapter inspection unavailable" in job["cleanup_error"]


def test_recover_stale_jobs_invalid_post_restoration_adapter_status_prevents_restart():
    """Invalid or unready post-restoration adapter status prevents scanner restart, records CLEANUP_FAILED, and releases lock."""
    job_id = f"test-stale-post-unready-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    initial_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0mon", "mode": "monitor"}],
    }
    post_unready_adapter = {
        "available": "false",  # invalid non-boolean or False
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
        "message": "Adapter dropped after restore",
    }

    with patch("ml.targeted_analyzer.read_adapter_status", side_effect=[initial_adapter, post_unready_adapter]), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:
        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "Adapter state unavailable or not ready" in recovered[0]["cleanup_error"]
        mock_start.assert_not_called()

    lock = AdapterProcessLock()
    assert lock.acquire() is True
    lock.release()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Adapter state unavailable or not ready" in job["cleanup_error"]


def test_run_task_aborts_on_invalid_capture_status():
    """run_targeted_analysis_task aborts before adapter takeover if read_capture_status is None, non-dict, missing 'running', or non-bool."""
    invalid_capture_returns = [
        None,
        "running",
        123,
        [],
        {},  # missing 'running'
        {"running": None},
        {"running": 0},
        {"running": 1},
        {"running": "false"},
        {"running": "true"},
    ]
    for bad_status in invalid_capture_returns:
        job_id = f"test-bad-cap-{uuid.uuid4()}"
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "interface": "wlan0",
            "duration_seconds": 1.0,
        })
        with patch("ml.targeted_analyzer.read_capture_status", return_value=bad_status), \
             patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable:
            run_targeted_analysis_task(
                analysis_id=job_id,
                bssid=TARGET_BSSID,
                ssid="TestOffice",
                channel=6,
                interface="wlan0",
                duration_seconds=1.0,
            )
            mock_enable.assert_not_called()

        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "FAILED"
        assert "packet capture status" in job["error_message"].lower() or "packet capture service status" in job["error_message"].lower()

        new_lock = AdapterProcessLock()
        assert new_lock.acquire() is True
        new_lock.release()




def test_run_task_aborts_on_invalid_initial_scanner_status():
    """run_targeted_analysis_task aborts before adapter takeover if read_scanner_status is None, non-dict, missing 'running', or non-bool."""
    invalid_scanner_returns = [
        None,
        "running",
        123,
        [],
        {},  # missing 'running'
        {"running": None},
        {"running": 0},
        {"running": 1},
        {"running": "false"},
        {"running": "true"},
    ]
    for bad_status in invalid_scanner_returns:
        job_id = f"test-bad-scan-init-{uuid.uuid4()}"
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "interface": "wlan0",
            "duration_seconds": 1.0,
        })
        with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
             patch("ml.targeted_analyzer.read_scanner_status", return_value=bad_status), \
             patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable:
            run_targeted_analysis_task(
                analysis_id=job_id,
                bssid=TARGET_BSSID,
                ssid="TestOffice",
                channel=6,
                interface="wlan0",
                duration_seconds=1.0,
            )
            mock_enable.assert_not_called()

        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "FAILED"
        assert "wi-fi scanner status" in job["error_message"].lower()

        new_lock = AdapterProcessLock()
        assert new_lock.acquire() is True
        new_lock.release()




def test_run_task_scanner_explicitly_stopped_allows_activation_without_stop():
    """When scanner is explicitly running=False, run_targeted_analysis_task does not call stop_scanner and enables monitor mode."""
    job_id = f"test-scan-stopped-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
    })
    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.stop_scanner") as mock_stop, \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon") as mock_enable, \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

        mock_stop.assert_not_called()
        mock_enable.assert_called_once_with("wlan0")
        mock_start.assert_not_called()  # scanner was NOT running, so must not restart

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "RESTORED"

    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()




















def test_run_task_scanner_confirmation_invalid_or_ambiguous_aborts():
    """When scanner confirmation is None, missing 'running', 0, 1, or 'false', run_targeted_analysis_task aborts before enabling monitor mode."""
    invalid_confirmations = [
        None,
        "stopped",
        123,
        {},
        {"running": None},
        {"running": 0},
        {"running": 1},
        {"running": "false"},
        {"running": "true"},
    ]
    for bad_confirm in invalid_confirmations:
        job_id = f"test-bad-confirm-{uuid.uuid4()}"
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "interface": "wlan0",
            "duration_seconds": 1.0,
        })
        with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
             patch("ml.targeted_analyzer.read_scanner_status", side_effect=[{"running": True}, bad_confirm]), \
             patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
             patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable:

            run_targeted_analysis_task(
                analysis_id=job_id,
                bssid=TARGET_BSSID,
                ssid="TestOffice",
                channel=6,
                interface="wlan0",
                duration_seconds=1.0,
            )
            mock_enable.assert_not_called()

        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "FAILED"
        assert "confirmation" in job["error_message"].lower()

        new_lock = AdapterProcessLock()
        assert new_lock.acquire() is True
        new_lock.release()




def test_run_task_invalid_stop_response_aborts_monitor_activation():
    """Invalid stop_scanner response (non-dict, ok=False, or non-200) aborts before monitor mode activation."""
    bad_stop_responses = [
        ({"ok": False, "message": "Failed to stop"}, 200),
        ({"ok": True}, 500),
        (None, 200),
        ("not-dict", 200),
    ]
    for stop_res, stop_code in bad_stop_responses:
        job_id = f"test-bad-stop-{uuid.uuid4()}"
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "interface": "wlan0",
            "duration_seconds": 1.0,
        })
        with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
             patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": True}), \
             patch("ml.targeted_analyzer.stop_scanner", return_value=(stop_res, stop_code)), \
             patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable:

            run_targeted_analysis_task(
                analysis_id=job_id,
                bssid=TARGET_BSSID,
                ssid="TestOffice",
                channel=6,
                interface="wlan0",
                duration_seconds=1.0,
            )
            mock_enable.assert_not_called()

        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "FAILED"
        assert "failed to stop wi-fi scanner" in job["error_message"].lower()

        new_lock = AdapterProcessLock()
        assert new_lock.acquire() is True
        new_lock.release()




def test_run_task_invalid_adapter_status_in_cleanup_blocks_scanner_restart():
    """Invalid preliminary and post-restoration adapter status blocks scanner restart and marks CLEANUP_FAILED."""
    job_id = f"test-bad-adapter-cleanup-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
    })
    bad_post_adapter = {
        "available": "false",  # unverified string
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True},  # initial
             {"running": False},  # confirm stop
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=bad_post_adapter), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )
        mock_start.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Adapter state uncertain after cleanup" in job["cleanup_error"]

    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()




















def test_recover_stale_jobs_malformed_persisted_scanner_was_running():
    """Malformed persisted scanner_was_running values ('true', '1', 2, [1]) in stale jobs do not trigger scanner restart."""
    for malformed_val in ["true", "1", 2, [1], {"val": 1}]:
        old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
        job_id = f"test-stale-malformed-was-running-{uuid.uuid4()}"
        stale_job = {
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "interface": "wlan0",
            "duration_seconds": 10.0,
            "status": "CAPTURING",
            "phase": "Capturing",
            "scanner_was_running": malformed_val,
            "created_at": old_time,
            "updated_at": old_time,
        }
        create_targeted_analysis_job(stale_job)
        mock_adapter = {
            "available": True,
            "state": "ready",
            "interfaces": [{"name": "wlan0", "mode": "managed"}],
        }
        with patch("ml.targeted_analyzer.get_stale_targeted_analysis_jobs", return_value=[stale_job]), \
             patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
             patch("ml.targeted_analyzer.read_scanner_status") as mock_scan_status, \
             patch("ml.targeted_analyzer.start_scanner") as mock_start:

            recovered = recover_stale_jobs(timeout_seconds=60.0)
            assert len(recovered) == 1
            assert recovered[0]["cleanup_status"] == "RESTORED"
            # Since scanner_was_running was malformed, scanner restart was not even queued or attempted!
            mock_start.assert_not_called()
            mock_scan_status.assert_not_called()

        new_lock = AdapterProcessLock()
        assert new_lock.acquire() is True
        new_lock.release()

def test_run_task_scanner_stop_failure_while_scanner_remains_running():
    """If stop_scanner fails and scanner remains running, cleanup verifies running scanner without restarting it."""
    job_id = f"test-stop-fail-remains-running-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
    })
    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True},  # initial pre-run check
             {"running": True, "interface": "wlan0"},  # unconfirmed-stop recovery check in cleanup
             {"running": True, "interface": "wlan0"},  # verify_scanner_running_on_interface check
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": False, "message": "Lock stuck"}, 500)), \
         patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable, \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
        )

        mock_enable.assert_not_called()
        # Must NOT call start_scanner because scanner was already running!
        mock_start.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "Failed to stop Wi-Fi scanner" in job["error_message"]
    # Cleanup succeeded in verifying scanner running on expected interface
    assert job["cleanup_status"] == "RESTORED"

    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()




















def test_run_task_stop_response_failure_even_though_scanner_stopped():
    """If stop_scanner returns failure response but scanner actually stopped, cleanup restarts it exactly once."""
    job_id = f"test-stop-resp-fail-actually-stopped-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
    })
    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True},  # initial pre-run check
             {"running": False},  # unconfirmed-stop recovery check: scanner is stopped
             {"running": True, "interface": "wlan0"},  # verification after restart
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": False, "message": "Gateway timeout"}, 504)), \
         patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable, \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)) as mock_start:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
        )

        mock_enable.assert_not_called()
        # Must restart scanner exactly once!
        mock_start.assert_called_once_with(interface="wlan0")

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "Failed to stop Wi-Fi scanner" in job["error_message"]
    assert job["cleanup_status"] == "RESTORED"

    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()




















def test_run_task_ambiguous_scanner_status_after_unconfirmed_stop():
    """If stopping failed and scanner status in cleanup is ambiguous/invalid, do not restart blindly and record CLEANUP_FAILED."""
    for bad_status in [None, "unknown", {"running": "false"}, {"running": None}, {}]:
        job_id = f"test-ambig-status-after-stop-{uuid.uuid4()}"
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "interface": "wlan0",
            "duration_seconds": 1.0,
        })
        mock_adapter = {
            "available": True,
            "state": "ready",
            "interfaces": [{"name": "wlan0", "mode": "managed"}],
        }
        with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
             patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
                 {"running": True},  # initial pre-run check
                 bad_status,  # unconfirmed-stop recovery check: ambiguous/invalid
             ]), \
             patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": False, "message": "Stop error"}, 500)), \
             patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable, \
             patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
             patch("ml.targeted_analyzer.start_scanner") as mock_start:

            run_targeted_analysis_task(
                analysis_id=job_id,
                bssid=TARGET_BSSID,
                ssid="TestOffice",
                channel=6,
                interface="wlan0",
                duration_seconds=1.0,
            )

            mock_enable.assert_not_called()
            mock_start.assert_not_called()

        job = get_targeted_analysis_job(job_id)
        assert job["cleanup_status"] == "CLEANUP_FAILED"
        assert "unconfirmed-stop recovery" in job["cleanup_error"]

        new_lock = AdapterProcessLock()
        assert new_lock.acquire() is True
        new_lock.release()


def test_run_task_scanner_successfully_stopped_and_restarted_once():
    """Scanner is positively confirmed stopped and restarted exactly once upon verified restoration."""
    job_id = f"test-confirmed-stop-restart-once-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
    })
    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True},  # initial check
             {"running": False},  # stop confirmation (confirmed stopped!)
             {"running": True, "interface": "wlan0"},  # restart verification
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)) as mock_stop, \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": True}, 202)) as mock_start:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

        mock_stop.assert_called_once()
        mock_start.assert_called_once_with(interface="wlan0")

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "RESTORED"
    assert job["cleanup_error"] is None

    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()




















def test_run_task_no_scanner_restart_when_adapter_restoration_fails():
    """No scanner restart is performed when adapter restoration fails, even if scanner was confirmed stopped."""
    job_id = f"test-confirmed-stop-no-restart-on-failed-restore-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
    })
    mock_adapter_stuck = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0mon", "mode": "monitor"}],
    }
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True},  # initial check
             {"running": False},  # stop confirmation (confirmed stopped!)
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter_stuck), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

        mock_start.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Scanner was not restarted because monitor restoration could not be verified" in job["cleanup_error"]

    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()


















































def test_recover_stale_jobs_post_restoration_inspection_raises_exception():
    """Post-restoration read_adapter_status exception marks jobs CLEANUP_FAILED, skips restart, and releases lock."""
    job_id = f"test-stale-post-inspect-err-{uuid.uuid4()}"
    old_time = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()

    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "monitor_interface": "wlan0mon",
        "duration_seconds": 10.0,
        "status": "CAPTURING",
        "phase": "Capturing",
        "scanner_was_running": 1,
        "created_at": old_time,
        "updated_at": old_time,
    })

    mock_status_before = {
        "available": True,
        "state": "ready",
        "interfaces": [
            {"name": "wlan0", "mode": "managed"},
            {"name": "wlan0mon", "mode": "monitor"},
        ],
    }

    with patch("ml.targeted_analyzer.read_adapter_status", side_effect=[mock_status_before, RuntimeError("PCIe link lost after restoration")]), \
         patch("ml.targeted_analyzer.restore_managed_mode") as mock_restore, \
         patch("ml.targeted_analyzer.start_scanner") as mock_start_scanner:

        recovered = recover_stale_jobs(timeout_seconds=60.0)
        assert len(recovered) == 1
        assert recovered[0]["cleanup_status"] == "CLEANUP_FAILED"
        assert "Post-restoration adapter verification error during recovery" in recovered[0]["cleanup_error"]

        mock_restore.assert_called_once_with("wlan0mon", original_interface="wlan0")
        mock_start_scanner.assert_not_called()

    # Lock must be released!
    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()


def test_run_task_stop_response_string_ok_rejected():
    """A stop response containing {'ok': 'false'} is rejected and does not set scanner_confirmed_stopped = True."""
    job_id = f"test-stop-string-ok-rejected-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
    })
    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True},  # initial pre-run check
             {"running": True, "interface": "wlan0"},  # unconfirmed-stop recovery check in cleanup
             {"running": True, "interface": "wlan0"},  # verify_scanner_running_on_interface check
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": "false", "message": "String ok rejection"}, 200)) as mock_stop, \
         patch("ml.targeted_analyzer.enable_monitor_mode") as mock_enable, \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.start_scanner") as mock_start:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
        )

        mock_stop.assert_called_once()
        mock_enable.assert_not_called()
        # If scanner_confirmed_stopped had been True, cleanup would have called start_scanner.
        # Because scanner_confirmed_stopped remained False, unconfirmed-stop recovery branch
        # was executed instead, which inspected the scanner and did NOT call start_scanner.
        mock_start.assert_not_called()

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "Failed to stop Wi-Fi scanner" in job["error_message"]
    assert job["cleanup_status"] == "RESTORED"

    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()


def test_run_task_restart_response_string_ok_rejected():
    """Scanner restart with {'ok': 'false'} and non-202 status code records a cleanup error."""
    job_id = f"test-restart-string-ok-rejected-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "interface": "wlan0",
        "duration_seconds": 1.0,
    })
    mock_adapter = {
        "available": True,
        "state": "ready",
        "interfaces": [{"name": "wlan0", "mode": "managed"}],
    }
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.read_scanner_status", side_effect=[
             {"running": True},  # initial check
             {"running": False},  # stop confirmation (confirmed stopped!)
         ]), \
         patch("ml.targeted_analyzer.stop_scanner", return_value=({"ok": True}, 200)), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_adapter_status", return_value=mock_adapter), \
         patch("ml.targeted_analyzer.start_scanner", return_value=({"ok": "false", "message": "Invalid ok"}, 500)) as mock_start:

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=1.0,
            sniff_fn=lambda **kwargs: None,
        )

        mock_start.assert_called_once_with(interface="wlan0")

    job = get_targeted_analysis_job(job_id)
    assert job["cleanup_status"] == "CLEANUP_FAILED"
    assert "Scanner restart error" in job["cleanup_error"]

    new_lock = AdapterProcessLock()
    assert new_lock.acquire() is True
    new_lock.release()


def test_targeted_inference_result_contains_all_31_features_and_vector():
    """Verify that inference result contains all 31 actual feature values and the 31-value vector matching V3_FEATURE_NAMES."""
    job_id = f"test-feat-values-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 5.0,
    })

    sufficient_packets = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(18)]

    def mock_sniff(iface, prn, timeout, store):
        for pkt in sufficient_packets:
            prn(pkt)

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}):

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=5.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result is not None
    assert result["verdict"] in ("NORMAL", "ATTACK")

    # 1. Contains all 31 actual feature values
    assert isinstance(result["features"], dict)
    assert len(result["features"]) == 31
    for feat_name in V3_FEATURE_NAMES:
        assert feat_name in result["features"]
        assert isinstance(result["features"][feat_name], (int, float))

    # 2. Vector has exactly 31 values in exact V3_FEATURE_NAMES order
    assert isinstance(result["feature_vector"], list)
    assert len(result["feature_vector"]) == 31
    for idx, feat_name in enumerate(V3_FEATURE_NAMES):
        assert result["feature_vector"][idx] == result["features"][feat_name]

    # Clearly identified interval
    assert result["capture_interval"] == "[0.0s - 5.0s]"
    assert isinstance(result["windows"], list)
    assert len(result["windows"]) == 1
    assert result["windows"][0]["interval_label"] == "[0.0s - 5.0s]"


def test_targeted_inference_missing_canonical_feature_raises_error():
    """Missing canonical feature causes an explicit error rather than silent zero substitution."""
    from ml.inference_service import V3InferenceService

    # 1. Test directly in V3InferenceService.analyze_window
    svc = V3InferenceService()
    norm_packets = [{
        "timestamp_epoch": 1000.0 + i * 0.1,
        "packet_type": "Beacon",
        "source_mac": TARGET_BSSID,
        "destination_mac": "ff:ff:ff:ff:ff:ff",
        "bssid": TARGET_BSSID,
        "frame_type": "Management",
        "retry_flag": 0,
    } for i in range(18)]

    def mock_extract_missing(pkts, window_seconds=5.0):
        from ml.feature_extractor import extract_window_features
        feats = extract_window_features(pkts, window_seconds=window_seconds)
        feats.pop("beacon_count", None)
        return feats

    with patch("ml.inference_service.extract_window_features", side_effect=mock_extract_missing):
        with pytest.raises(ValueError, match=r"(?i)missing canonical AWID3 features"):
            svc.analyze_window(norm_packets)

    # 2. Test in run_targeted_analysis_task: missing feature causes task to fail explicitly
    job_id = f"test-missing-feat-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 5.0,
    })

    sufficient_packets = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(18)]

    def mock_sniff(iface, prn, timeout, store):
        for pkt in sufficient_packets:
            prn(pkt)

    mock_bad_features = {name: 1.0 for name in V3_FEATURE_NAMES}
    mock_bad_features.pop("total_packets", None)  # omit canonical feature

    mock_inf_return = {
        "prediction": 0,
        "label": "Normal",
        "normal_probability": 0.9,
        "attack_probability": 0.1,
        "total_packets": 18,
        "features": mock_bad_features,
        "feature_vector": [1.0] * 30,
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.return_value = mock_inf_return

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=5.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "FAILED"
    assert "Missing canonical AWID3 feature" in job["error_message"]


def test_targeted_inference_five_second_window_passed_to_service():
    """A five-second window (window_seconds=5.0) is strictly passed to the inference service regardless of capture duration."""
    job_id = f"test-5s-window-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 10.0,
    })

    sufficient_packets = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(18)]

    def mock_sniff(iface, prn, timeout, store):
        for pkt in sufficient_packets:
            prn(pkt)

    mock_inf_return = {
        "prediction": 0,
        "label": "Normal",
        "normal_probability": 0.95,
        "attack_probability": 0.05,
        "total_packets": 18,
        "features": {name: 0.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [0.0] * 31,
    }

    with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.return_value = mock_inf_return

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=10.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

        mock_v3_instance.analyze_window.assert_called()
        for call_obj in mock_v3_instance.analyze_window.call_args_list:
            _, kwargs = call_obj
            assert kwargs.get("window_seconds") == 5.0


def test_targeted_inference_longer_capture_handled_as_separate_windows():
    """A longer capture (e.g. 10s) is handled as separate chronological 5-second windows."""
    job_id = f"test-longer-capture-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 10.0,
    })

    now_base = 1000.0
    clock = [now_base]
    w0_pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(16)]
    w1_pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=12) for _ in range(17)]

    def mock_sniff(iface, prn, timeout, store):
        for i, pkt in enumerate(w0_pkts):
            clock[0] = now_base + i * 0.2
            prn(pkt)
        for i, pkt in enumerate(w1_pkts):
            clock[0] = now_base + 5.5 + i * 0.2
            prn(pkt)

    mock_inf_w0 = {
        "prediction": 0,
        "label": "Normal",
        "normal_probability": 0.98,
        "attack_probability": 0.02,
        "total_packets": 16,
        "features": {name: 0.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [0.0] * 31,
    }
    mock_inf_w1 = {
        "prediction": 1,
        "label": "Attack (Deauth Flood)",
        "normal_probability": 0.05,
        "attack_probability": 0.95,
        "total_packets": 17,
        "features": {name: 1.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [1.0] * 31,
    }

    with patch("time.time", side_effect=lambda: clock[0]), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.side_effect = [mock_inf_w0, mock_inf_w1]

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=10.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

        assert mock_v3_instance.analyze_window.call_count == 2
        for call_obj in mock_v3_instance.analyze_window.call_args_list:
            _, kwargs = call_obj
            assert kwargs.get("window_seconds") == 5.0

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result["verdict"] == "ATTACK"
    assert result["prediction"] == 1
    assert result["label"] == "Attack (Deauth Flood)"
    assert result["attack_probability"] == 0.95
    assert result["capture_interval"] == "[5.0s - 10.0s]"
    assert result["decisive_window_index"] == 1
    assert result["decisive_interval"] == "[5.0s - 10.0s]"
    assert result["evaluated_windows_count"] == 2
    assert result["total_windows_count"] == 2
    assert len(result["windows"]) == 2
    assert result["windows"][0]["interval_label"] == "[0.0s - 5.0s]"
    assert result["windows"][1]["interval_label"] == "[5.0s - 10.0s]"
    assert "decisive evaluated 5-second window ([5.0s - 10.0s])" in result["disclaimer"]


def test_targeted_inference_incomplete_trailing_window_not_used():
    """An incomplete trailing window (e.g. 7-second capture with 2-second tail) is not used for inference."""
    job_id = f"test-incomplete-trail-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 7.0,
    })

    now_base = 2000.0
    clock = [now_base]
    w0_pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(16)]
    trailing_pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=12) for _ in range(16)]

    def mock_sniff(iface, prn, timeout, store):
        for i, pkt in enumerate(w0_pkts):
            clock[0] = now_base + i * 0.2
            prn(pkt)
        for i, pkt in enumerate(trailing_pkts):
            clock[0] = now_base + 5.5 + i * 0.05
            prn(pkt)

    mock_inf_w0 = {
        "prediction": 0,
        "label": "Normal",
        "normal_probability": 0.97,
        "attack_probability": 0.03,
        "total_packets": 16,
        "features": {name: 0.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [0.0] * 31,
    }

    with patch("time.time", side_effect=lambda: clock[0]), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.return_value = mock_inf_w0

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=7.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

        # Only 1 full 5-second window fits in 7 seconds; trailing 2 seconds MUST NOT trigger analyze_window!
        assert mock_v3_instance.analyze_window.call_count == 1
        call_args, call_kwargs = mock_v3_instance.analyze_window.call_args
        assert call_kwargs.get("window_seconds") == 5.0
        assert len(call_args[0]) == 16

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result["verdict"] == "NORMAL"
    assert result["duration_seconds"] == 7.0
    assert result["capture_interval"] == "[0.0s - 5.0s]"
    assert result["decisive_window_index"] == 0
    assert result["decisive_interval"] == "[0.0s - 5.0s]"
    assert result["evaluated_windows_count"] == 1
    assert result["total_windows_count"] == 1
    assert len(result["windows"]) == 1
    assert "decisive evaluated 5-second window ([0.0s - 5.0s])" in result["disclaimer"]


def test_targeted_inference_insufficient_packets_no_normal_or_attack():
    """Insufficient packet data does not produce a NORMAL or ATTACK prediction."""
    for test_case in [
        {"duration": 3.0, "pkt_count": 20},  # Duration < 5s: no valid window can be formed
        {"duration": 10.0, "pkt_count": 8},  # 8 packets distributed across 10s: neither window reaches threshold
    ]:
        job_id = f"test-insuff-{uuid.uuid4()}"
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "duration_seconds": test_case["duration"],
        })

        pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(test_case["pkt_count"])]

        def mock_sniff(iface, prn, timeout, store):
            for pkt in pkts:
                prn(pkt)

        with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
             patch("ml.targeted_analyzer.restore_managed_mode"), \
             patch("ml.targeted_analyzer.set_channel", return_value=True), \
             patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
             patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
             patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

            run_targeted_analysis_task(
                analysis_id=job_id,
                bssid=TARGET_BSSID,
                ssid="TestOffice",
                channel=6,
                interface="wlan0",
                duration_seconds=test_case["duration"],
                min_packets_threshold=15,
                sniff_fn=mock_sniff,
            )

            mock_v3_cls.return_value.analyze_window.assert_not_called()

        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "COMPLETED"
        result = job["result"]
        assert result["verdict"] == "INSUFFICIENT_DATA"
        assert result["verdict"] not in ("NORMAL", "ATTACK")
        assert result["prediction"] is None
        assert result["label"] == "Insufficient Data"
        assert result["features"] is None
        assert result["feature_vector"] is None


def test_targeted_inference_anchored_to_capture_start_not_first_packet():
    """Windows are anchored to capture start timestamp, not the first packet timestamp."""
    job_id = f"test-capture-start-anchor-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 10.0,
    })

    now_base = 5000.0
    clock = [now_base]
    pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(16)]

    def mock_sniff(iface, prn, timeout, store):
        for i, pkt in enumerate(pkts):
            clock[0] = now_base + 3.0 + i * 0.1  # 5003.0 to 5004.5
            prn(pkt)

    mock_inf = {
        "prediction": 0,
        "label": "Normal",
        "normal_probability": 0.99,
        "attack_probability": 0.01,
        "total_packets": 16,
        "features": {name: 0.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [0.0] * 31,
    }

    with patch("time.time", side_effect=lambda: clock[0]), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.return_value = mock_inf

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=10.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

        assert mock_v3_instance.analyze_window.call_count == 1

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result["capture_start_epoch"] == 5000.0
    assert len(result["windows"]) == 2

    # Window 0 must start at capture_start_epoch (5000.0), NOT at first packet arrival (5003.0)
    w0 = result["windows"][0]
    assert w0["window_start"] == 5000.0
    assert w0["window_end"] == 5005.0
    assert w0["interval_label"] == "[0.0s - 5.0s]"
    assert w0["packet_count"] == 16
    assert w0["status"] == "COMPLETED"

    # Window 1 starts at 5005.0 and ends at 5010.0 with 0 packets
    w1 = result["windows"][1]
    assert w1["window_start"] == 5005.0
    assert w1["window_end"] == 5010.0
    assert w1["interval_label"] == "[5.0s - 10.0s]"
    assert w1["packet_count"] == 0
    assert w1["status"] == "INSUFFICIENT_DATA"

    assert result["decisive_window_index"] == 0
    assert result["decisive_interval"] == "[0.0s - 5.0s]"
    assert "decisive evaluated 5-second window ([0.0s - 5.0s])" in result["disclaimer"]


def test_targeted_inference_packet_on_window_boundary():
    """Packets falling exactly on window boundaries are partitioned without omission or double-counting."""
    job_id = f"test-boundary-pkts-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 10.0,
    })

    now_base = 6000.0
    clock = [now_base]

    w0_pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(15)]
    boundary_pkt_5s = _generate_synthetic_dot11_packet(TARGET_BSSID, subtype=12)
    w1_middle_pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=12) for _ in range(14)]
    boundary_pkt_10s = _generate_synthetic_dot11_packet(TARGET_BSSID, subtype=12)

    def mock_sniff(iface, prn, timeout, store):
        for i, pkt in enumerate(w0_pkts):
            clock[0] = now_base + i * 0.3  # 6000.0 to 6004.2
            prn(pkt)
        # Exactly on the 5.0s boundary: belongs in window 1 [6005.0, 6010.0]
        clock[0] = now_base + 5.0
        prn(boundary_pkt_5s)
        for i, pkt in enumerate(w1_middle_pkts):
            clock[0] = now_base + 5.2 + i * 0.3  # 6005.2 to 6009.1
            prn(pkt)
        # Exactly on the 10.0s boundary: belongs in final window 1
        clock[0] = now_base + 10.0
        prn(boundary_pkt_10s)

    mock_inf_w0 = {
        "prediction": 0,
        "label": "Normal",
        "normal_probability": 0.95,
        "attack_probability": 0.05,
        "total_packets": 15,
        "features": {name: 0.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [0.0] * 31,
    }
    mock_inf_w1 = {
        "prediction": 1,
        "label": "Attack (Deauth Flood)",
        "normal_probability": 0.02,
        "attack_probability": 0.98,
        "total_packets": 16,
        "features": {name: 1.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [1.0] * 31,
    }

    with patch("time.time", side_effect=lambda: clock[0]), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.side_effect = [mock_inf_w0, mock_inf_w1]

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=10.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

        assert mock_v3_instance.analyze_window.call_count == 2
        calls = mock_v3_instance.analyze_window.call_args_list
        assert len(calls[0][0][0]) == 15
        assert len(calls[1][0][0]) == 16

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result["windows"][0]["packet_count"] == 15
    assert result["windows"][1]["packet_count"] == 16


def test_targeted_inference_incomplete_trailing_window_boundary():
    """Incomplete trailing window packets are excluded from inference and not merged into prior windows."""
    job_id = f"test-incomplete-trail-boundary-{uuid.uuid4()}"
    create_targeted_analysis_job({
        "analysis_id": job_id,
        "bssid": TARGET_BSSID,
        "ssid": "TestOffice",
        "channel": 6,
        "duration_seconds": 8.0,
    })

    now_base = 7000.0
    clock = [now_base]
    w0_pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(16)]
    trailing_pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=12) for _ in range(20)]

    def mock_sniff(iface, prn, timeout, store):
        for i, pkt in enumerate(w0_pkts):
            clock[0] = now_base + i * 0.25  # 7000.0 to 7003.75
            prn(pkt)
        for i, pkt in enumerate(trailing_pkts):
            clock[0] = now_base + 5.1 + i * 0.1  # 7005.1 to 7007.0
            prn(pkt)

    mock_inf = {
        "prediction": 0,
        "label": "Normal",
        "normal_probability": 0.98,
        "attack_probability": 0.02,
        "total_packets": 16,
        "features": {name: 0.0 for name in V3_FEATURE_NAMES},
        "feature_vector": [0.0] * 31,
    }

    with patch("time.time", side_effect=lambda: clock[0]), \
         patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
         patch("ml.targeted_analyzer.restore_managed_mode"), \
         patch("ml.targeted_analyzer.set_channel", return_value=True), \
         patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
         patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
         patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

        mock_v3_instance = mock_v3_cls.return_value
        mock_v3_instance.analyze_window.return_value = mock_inf

        run_targeted_analysis_task(
            analysis_id=job_id,
            bssid=TARGET_BSSID,
            ssid="TestOffice",
            channel=6,
            interface="wlan0",
            duration_seconds=8.0,
            min_packets_threshold=15,
            sniff_fn=mock_sniff,
        )

        assert mock_v3_instance.analyze_window.call_count == 1
        call_args, call_kwargs = mock_v3_instance.analyze_window.call_args
        assert call_kwargs.get("window_seconds") == 5.0
        assert len(call_args[0]) == 16

    job = get_targeted_analysis_job(job_id)
    assert job["status"] == "COMPLETED"
    result = job["result"]
    assert result["total_windows_count"] == 1
    assert result["evaluated_windows_count"] == 1
    assert len(result["windows"]) == 1
    assert result["windows"][0]["packet_count"] == 16
    assert result["windows"][0]["interval_label"] == "[0.0s - 5.0s]"


def test_targeted_inference_rejects_non_finite_features():
    """Inference-result validation rejects NaN, +inf, -inf in canonical AWID3 features dictionary."""
    non_finite_values = [float("nan"), float("inf"), float("-inf")]
    for bad_val in non_finite_values:
        job_id = f"test-non-finite-feat-{uuid.uuid4()}"
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "duration_seconds": 5.0,
        })

        pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(16)]
        bad_features = {name: 0.0 for name in V3_FEATURE_NAMES}
        bad_features[V3_FEATURE_NAMES[0]] = bad_val
        bad_vector = [0.0] * 31
        bad_vector[0] = bad_val

        mock_inf = {
            "prediction": 0,
            "label": "Normal",
            "normal_probability": 0.99,
            "attack_probability": 0.01,
            "total_packets": 16,
            "features": bad_features,
            "feature_vector": bad_vector,
        }

        with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
             patch("ml.targeted_analyzer.restore_managed_mode"), \
             patch("ml.targeted_analyzer.set_channel", return_value=True), \
             patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
             patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
             patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

            mock_v3_cls.return_value.analyze_window.return_value = mock_inf
            run_targeted_analysis_task(
                analysis_id=job_id,
                bssid=TARGET_BSSID,
                ssid="TestOffice",
                channel=6,
                interface="wlan0",
                duration_seconds=5.0,
                min_packets_threshold=15,
                sniff_fn=lambda iface, prn, timeout, store: [prn(p) for p in pkts],
            )

        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "FAILED"
        assert "non-finite value" in job["error_message"].lower()
        assert V3_FEATURE_NAMES[0] in job["error_message"]


def test_targeted_inference_rejects_non_finite_vector():
    """Inference-result validation rejects NaN, +inf, -inf in feature_vector."""
    for bad_val in [float("nan"), float("inf"), float("-inf")]:
        job_id = f"test-non-finite-vec-{uuid.uuid4()}"
        create_targeted_analysis_job({
            "analysis_id": job_id,
            "bssid": TARGET_BSSID,
            "ssid": "TestOffice",
            "channel": 6,
            "duration_seconds": 5.0,
        })

        pkts = [_generate_synthetic_dot11_packet(TARGET_BSSID, subtype=8) for _ in range(16)]
        valid_features = {name: 0.0 for name in V3_FEATURE_NAMES}
        bad_vector = [0.0] * 31
        bad_vector[5] = bad_val

        mock_inf = {
            "prediction": 0,
            "label": "Normal",
            "normal_probability": 0.99,
            "attack_probability": 0.01,
            "total_packets": 16,
            "features": valid_features,
            "feature_vector": bad_vector,
        }

        with patch("ml.targeted_analyzer.enable_monitor_mode", return_value="wlan0mon"), \
             patch("ml.targeted_analyzer.restore_managed_mode"), \
             patch("ml.targeted_analyzer.set_channel", return_value=True), \
             patch("ml.targeted_analyzer.verify_monitor_channel", return_value=True), \
             patch("ml.targeted_analyzer.read_scanner_status", return_value={"running": False}), \
             patch("ml.targeted_analyzer.V3InferenceService") as mock_v3_cls:

            mock_v3_cls.return_value.analyze_window.return_value = mock_inf
            run_targeted_analysis_task(
                analysis_id=job_id,
                bssid=TARGET_BSSID,
                ssid="TestOffice",
                channel=6,
                interface="wlan0",
                duration_seconds=5.0,
                min_packets_threshold=15,
                sniff_fn=lambda iface, prn, timeout, store: [prn(p) for p in pkts],
            )

        job = get_targeted_analysis_job(job_id)
        assert job["status"] == "FAILED"
        assert "non-finite value" in job["error_message"].lower() or "mismatch" in job["error_message"].lower()
        assert V3_FEATURE_NAMES[5] in job["error_message"]


def test_start_targeted_analysis_hardened_capture_preflight(tmp_path):
    """start_targeted_analysis preflight rejects non-dict or ambiguous capture status and releases lock."""
    csv_file = tmp_path / "wifi_scan_results.csv"
    with open(csv_file, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["SSID", "BSSID", "Channel", "Frequency", "Signal", "Encryption"])
        writer.writerow(["TestOffice", TARGET_BSSID, "6", "2.437 GHz", "-55 dBm", "WPA2"])

    # 1. Non-dict responses -> 503
    for bad_status in [None, "running", 123, []]:
        with patch("ml.targeted_analyzer.read_capture_status", return_value=bad_status):
            resp, code = start_targeted_analysis(TARGET_BSSID, csv_path=csv_file)
            assert code == 503
            assert resp["ok"] is False
            assert "expected dictionary" in resp["message"].lower()

            # Ensure lock was released
            new_lock = AdapterProcessLock()
            assert new_lock.acquire() is True
            new_lock.release()

    # 2. Ambiguous 'running' values -> 503
    for bad_running in [{}, {"running": None}, {"running": "false"}, {"running": "true"}, {"running": 0}, {"running": 1}]:
        with patch("ml.targeted_analyzer.read_capture_status", return_value=bad_running):
            resp, code = start_targeted_analysis(TARGET_BSSID, csv_path=csv_file)
            assert code == 503
            assert resp["ok"] is False
            assert "ambiguous packet capture service status" in resp["message"].lower()

            # Ensure lock was released
            new_lock = AdapterProcessLock()
            assert new_lock.acquire() is True
            new_lock.release()

    # 3. Explicit running is True -> 409
    with patch("ml.targeted_analyzer.read_capture_status", return_value={"running": True}):
        resp, code = start_targeted_analysis(TARGET_BSSID, csv_path=csv_file)
        assert code == 409
        assert resp["ok"] is False
        assert "global packet capture" in resp["message"].lower()

        new_lock = AdapterProcessLock()
        assert new_lock.acquire() is True
        new_lock.release()
