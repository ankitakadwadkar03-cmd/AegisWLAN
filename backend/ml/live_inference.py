"""Live packet window buffer for streaming WiFi intrusion detection inference."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

try:
    from ml.inference_service import V3InferenceService, create_v3_inference_service
except ImportError:
    try:
        from .inference_service import V3InferenceService, create_v3_inference_service
    except ImportError:
        from backend.ml.inference_service import (
            V3InferenceService,
            create_v3_inference_service,
        )

try:
    from data.incident_store import create_incident, initialize_database
except ImportError:
    try:
        from backend.data.incident_store import create_incident, initialize_database
    except ImportError:
        from ..data.incident_store import create_incident, initialize_database


DEFAULT_WINDOW_SECONDS = 5.0
MAX_OBSERVED_ENTITIES = 10
IGNORED_ENTITY_VALUES = {"", "UNKNOWN", "NONE", "N/A"}
IGNORED_BSSID_VALUES = IGNORED_ENTITY_VALUES | {"BROADCAST", "FF:FF:FF:FF:FF:FF"}
DEFAULT_STATUS_PATH = (
    Path(__file__).resolve().parents[1]
    / "data"
    / "packet_logs"
    / "ml_live_status.json"
)


def _normalize_mac_entity(value: Any, allow_broadcast: bool = False) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    upper = text.upper()
    if upper in IGNORED_ENTITY_VALUES:
        return None
    if upper in {"BROADCAST", "FF:FF:FF:FF:FF:FF"}:
        return "Broadcast" if allow_broadcast else None
    return upper


def _summarize_entity(
    counter: Counter[str],
    singular_label: str,
    plural_label: str,
) -> tuple[str | None, list[dict[str, Any]]]:
    """Return a truthful scalar summary and bounded entity count list."""
    if not counter:
        return None, []

    ordered = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    bounded = [
        {"value": entity, "packet_count": count}
        for entity, count in ordered[:MAX_OBSERVED_ENTITIES]
    ]
    if len(counter) == 1:
        return ordered[0][0], bounded
    return f"Ambiguous ({len(counter)} {plural_label} observed)", bounded


def determine_live_attack_category(
    packets: list[dict[str, Any]],
    features: dict[str, Any] | None,
) -> str:
    """Assign an attack category only when deterministic frame evidence supports it.

    Never presents an inferred subtype as a verified attack; defaults to
    'ML-detected anomaly' when deterministic evidence is insufficient or mixed.
    """
    feat = features or {}
    deauth_count = int(feat.get("deauth_count") or 0)
    disas_count = int(feat.get("disassociation_count") or 0)
    reassoc_count = int(feat.get("reassociation_count") or 0)
    max_deauth_1s = int(feat.get("max_deauth_1s") or 0)
    max_disas_1s = int(feat.get("max_disassoc_1s") or 0)

    # Also verify directly from window packet_type values if features lacked counts
    if packets and deauth_count == 0 and disas_count == 0 and reassoc_count == 0:
        for pkt in packets:
            ptype = pkt.get("packet_type")
            if ptype == "Deauthentication":
                deauth_count += 1
            elif ptype == "Disassociation":
                disas_count += 1
            elif ptype in ("Reassociation Request", "Reassociation Response"):
                reassoc_count += 1

    has_deauth_burst = deauth_count >= 3 or max_deauth_1s >= 2
    has_disas_burst = disas_count >= 3 or max_disas_1s >= 2
    has_reassoc_burst = reassoc_count >= 3

    active_subtypes: list[str] = []
    if has_deauth_burst:
        active_subtypes.append("Deauth")
    if has_disas_burst:
        active_subtypes.append("Disas")
    if has_reassoc_burst:
        active_subtypes.append("(Re)Assoc")

    if len(active_subtypes) == 1:
        return f"{active_subtypes[0]} (Observed Frames)"
    if len(active_subtypes) > 1:
        return f"{' / '.join(active_subtypes)} (Observed Frames)"
    return "ML-detected anomaly"


def extract_window_forensic_metadata(
    packets: list[dict[str, Any]],
    inference_result: dict[str, Any],
) -> dict[str, Any]:
    """Extract bounded, honest forensic metadata from a 5-second packet window."""
    source_counts: Counter[str] = Counter()
    dest_counts: Counter[str] = Counter()
    bssid_counts: Counter[str] = Counter()
    ssid_counts: Counter[str] = Counter()
    channel_counts: Counter[str] = Counter()

    for pkt in packets:
        src = _normalize_mac_entity(pkt.get("source_mac"), allow_broadcast=False)
        if src:
            source_counts[src] += 1

        dst = _normalize_mac_entity(pkt.get("destination_mac"), allow_broadcast=True)
        if dst:
            dest_counts[dst] += 1

        bssid = _normalize_mac_entity(pkt.get("bssid"), allow_broadcast=False)
        if bssid:
            bssid_counts[bssid] += 1

        raw_ssid = pkt.get("ssid")
        if raw_ssid is not None:
            ssid_text = str(raw_ssid).strip()
            if ssid_text and ssid_text.upper() not in IGNORED_ENTITY_VALUES:
                ssid_counts[ssid_text] += 1

        raw_ch = pkt.get("channel")
        if raw_ch is not None and not isinstance(raw_ch, bool):
            try:
                ch_int = int(raw_ch)
                if ch_int > 0:
                    channel_counts[str(ch_int)] += 1
            except (TypeError, ValueError):
                pass

    observed_source_mac, source_list = _summarize_entity(source_counts, "source MAC", "source MACs")
    observed_destination_mac, dest_list = _summarize_entity(dest_counts, "destination MAC", "destination MACs")
    observed_bssid, bssid_list = _summarize_entity(bssid_counts, "BSSID", "BSSIDs")
    observed_ssid, ssid_list = _summarize_entity(ssid_counts, "SSID", "SSIDs")
    observed_channel, channel_list = _summarize_entity(channel_counts, "channel", "channels")

    ambiguous_axes: list[str] = []
    if len(bssid_counts) > 1:
        ambiguous_axes.append(f"{len(bssid_counts)} BSSIDs")
    if len(source_counts) > 1:
        ambiguous_axes.append(f"{len(source_counts)} source MACs")
    if len(ssid_counts) > 1:
        ambiguous_axes.append(f"{len(ssid_counts)} SSIDs")
    if len(channel_counts) > 1:
        ambiguous_axes.append(f"{len(channel_counts)} channels")

    is_ambiguous = len(ambiguous_axes) > 0
    if is_ambiguous:
        attribution_note = (
            f"Ambiguous window attribution: observed {', '.join(ambiguous_axes)} within this "
            "5.0s detection window. Entities reflect observed window traffic, not confirmed "
            "single-source attack attribution."
        )
    elif observed_bssid or observed_source_mac:
        attribution_note = (
            "Single observed entity set within this 5.0s window. Reflects observed frame metadata "
            "only (not confirmed physical attacker attribution without targeted investigation)."
        )
    else:
        attribution_note = (
            "No valid BSSID or source MAC identifiers were observed in this detection window."
        )

    attack_category = (
        determine_live_attack_category(packets, inference_result.get("features"))
        if inference_result.get("prediction") == 1
        else None
    )

    evidence_metadata = {
        "is_ambiguous": is_ambiguous,
        "unique_counts": {
            "source_macs": len(source_counts),
            "destination_macs": len(dest_counts),
            "bssids": len(bssid_counts),
            "ssids": len(ssid_counts),
            "channels": len(channel_counts),
        },
        "observed_source_macs": source_list,
        "observed_destination_macs": dest_list,
        "observed_bssids": bssid_list,
        "observed_ssids": ssid_list,
        "observed_channels": channel_list,
    }

    return {
        "attack_category": attack_category,
        "observed_source_mac": observed_source_mac,
        "observed_destination_mac": observed_destination_mac,
        "observed_bssid": observed_bssid,
        "observed_ssid": observed_ssid,
        "observed_channel": observed_channel,
        "attribution_note": attribution_note,
        "evidence_metadata": evidence_metadata,
    }


class LiveInferenceBuffer:
    """Buffer streaming packets into 5-second chronological windows for ML inference."""

    def __init__(
        self,
        inference_service: V3InferenceService | None = None,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        status_path: str | Path | None = DEFAULT_STATUS_PATH,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than 0.")

        self.window_seconds = float(window_seconds)
        self.inference_service = (
            inference_service
            if inference_service is not None
            else create_v3_inference_service()
        )
        self.status_path = (
            Path(status_path)
            if status_path is not None
            else None
        )
        self.current_window: list[dict[str, Any]] = []
        self.window_start: float | None = None
        self.latest_result: dict[str, Any] | None = None

        initialize_database()

    def add_packet(self, packet: Any) -> dict[str, Any] | None:
        """Add a packet to the current window buffer.

        The first packet establishes the window start. Subsequent packets with
        timestamp < window_start + window_seconds remain in the current window.
        A packet at or after the boundary finalizes the previous window, triggers
        inference via V3InferenceService, and becomes the first packet of the
        next window.

        Returns the inference result if a window completed, otherwise None.
        """
        packet_dict = self._convert_packet(packet)
        timestamp = float(packet_dict["timestamp_epoch"])

        if self.window_start is None or not self.current_window:
            self.window_start = timestamp
            self.current_window = [packet_dict]
            return None

        if timestamp < self.window_start + self.window_seconds:
            self.current_window.append(packet_dict)
            return None

        # Boundary reached: finalize the current window and start the next window.
        completed_window = self.current_window
        self.current_window = [packet_dict]
        self.window_start = timestamp

        return self._finalize_window(completed_window)

    def get_latest_result(self) -> dict[str, Any] | None:
        """Return the latest completed inference result, or None if no window was analyzed."""
        return self.latest_result

    def flush(self) -> dict[str, Any] | None:
        """Immediately infer the current non-empty window.

        Never runs inference if the window is empty.
        Returns the inference result if a window was analyzed, otherwise None.
        """
        if not self.current_window:
            return None

        completed_window = self.current_window
        self.current_window = []
        self.window_start = None

        return self._finalize_window(completed_window)

    def _finalize_window(self, completed_window: list[dict[str, Any]]) -> dict[str, Any]:
        """Run frozen ML inference on a completed window and attach observed metadata."""
        result = self.inference_service.analyze_window(
            completed_window,
            window_seconds=self.window_seconds,
        )
        forensic_meta = extract_window_forensic_metadata(completed_window, result)
        enriched = {
            **result,
            **forensic_meta,
        }
        self.latest_result = enriched
        if enriched.get("prediction") == 1:
            create_incident(enriched)
        self._write_status(enriched)
        return enriched

    def reset(self) -> None:
        """Reset the buffer state and clear the latest result."""
        self.current_window = []
        self.window_start = None
        self.latest_result = None

    def clear(self) -> None:
        """Clear the buffer state and latest result (alias for reset)."""
        self.reset()

    def _write_status(self, result: dict[str, Any]) -> None:
        """Atomically persist the latest inference result to disk."""
        if self.status_path is None:
            return

        try:
            self.status_path.parent.mkdir(parents=True, exist_ok=True)
            temp_path = self.status_path.with_suffix(
                self.status_path.suffix + ".tmp"
            )
            temp_path.write_text(
                json.dumps(result, indent=2),
                encoding="utf-8",
            )
            temp_path.replace(self.status_path)
        except OSError:
            pass

    @staticmethod
    def _convert_packet(packet: Any) -> dict[str, Any]:
        """Convert a PacketAnalysis object or dict to the format expected by V3InferenceService."""
        if isinstance(packet, dict):
            converted = dict(packet)
        elif is_dataclass(packet):
            converted = asdict(packet)
        elif hasattr(packet, "__dict__"):
            converted = dict(vars(packet))
        else:
            raise TypeError(f"Unsupported packet type: {type(packet)!r}")

        if "timestamp_epoch" not in converted or converted["timestamp_epoch"] is None:
            raise ValueError("Packet is missing required field: 'timestamp_epoch'")

        return converted
