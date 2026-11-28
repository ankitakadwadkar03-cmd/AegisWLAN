"""802.11 packet parsing for NetShield ML WIDS.

This module extracts packet metadata only.
It does NOT decide whether traffic is malicious.
Attack detection will be handled by the ML pipeline.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import time
from typing import Any

from scapy.layers.dot11 import Dot11, Dot11Deauth, Dot11Disas, Dot11Elt
from scapy.layers.eap import EAPOL



def extract_reliable_bssid(dot11: Dot11) -> str | None:
    """Extract authoritative BSSID based on 802.11 To/From DS semantics.

    Returns normalized upper-case MAC string, or None if BSSID is ambiguous,
    absent, broadcast, or WDS.
    """
    try:
        fcfield = int(getattr(dot11, "FCfield", 0) or 0)
    except (TypeError, ValueError):
        fcfield = 0

    to_ds = 1 if fcfield & 0x01 else 0
    from_ds = 1 if fcfield & 0x02 else 0

    # Type 0: Management frames
    if dot11.type == 0:
        # Exclude all probe requests (subtype 4): probe requests do not identify an authoritative BSSID
        if dot11.subtype == 4:
            return None
        # Deauthentication (12) and Disassociation (10): BSSID is strictly addr3
        if dot11.subtype in (10, 12):
            mac = getattr(dot11, "addr3", None)
            if mac and str(mac).lower() != "ff:ff:ff:ff:ff:ff":
                return str(mac).upper()
            return None
        # Other management frames (Beacons, Probes, Auth, Assoc): addr3 or addr2
        mac = getattr(dot11, "addr3", None) or getattr(dot11, "addr2", None)
        if mac and str(mac).lower() != "ff:ff:ff:ff:ff:ff":
            return str(mac).upper()
        return None

    # Type 2: Data frames
    if dot11.type == 2:
        if to_ds == 0 and from_ds == 0:
            mac = getattr(dot11, "addr3", None)  # IBSS / direct
        elif to_ds == 1 and from_ds == 0:
            mac = getattr(dot11, "addr1", None)  # Uplink (STA -> AP): Addr1 is Receiver / AP BSSID
        elif to_ds == 0 and from_ds == 1:
            mac = getattr(dot11, "addr2", None)  # Downlink (AP -> STA): Addr2 is Transmitter / AP BSSID
        else:
            # to_ds == 1 and from_ds == 1: WDS Bridge
            return None

        if mac and str(mac).lower() != "ff:ff:ff:ff:ff:ff":
            return str(mac).upper()
        return None

    # Type 1: Control frames (ACK, CTS, RTS) generally do not contain BSSID
    return None


def is_frame_for_bssid(dot11: Dot11, target_bssid: str) -> bool:
    """Check if an 802.11 frame reliably belongs to the target BSSID.

    Strict rules:
    - Target BSSID is normalized to uppercase.
    - Deauth / Disassociation: addr3 must strictly match target_bssid.
    - Data & other management: extract_reliable_bssid(dot11) must match target_bssid.
    - Ambiguous / WDS / broadcast / probe request frames return False.
    """
    if not target_bssid:
        return False
    target_clean = str(target_bssid).strip().upper()

    # Management frames: Deauth (12) / Disassociation (10)
    if dot11.type == 0 and dot11.subtype in (10, 12):
        addr3 = getattr(dot11, "addr3", None)
        if not addr3:
            return False
        return str(addr3).strip().upper() == target_clean

    extracted = extract_reliable_bssid(dot11)
    if not extracted:
        return False
    return extracted == target_clean


@dataclass(frozen=True)
class PacketAnalysis:
    """Normalized metadata extracted from one WiFi frame."""

    timestamp: str
    timestamp_epoch: float
    packet_type: str
    source_mac: str
    destination_mac: str
    bssid: str
    ssid: str | None
    frame_type: str
    frame_type_id: int | None
    frame_subtype_id: int | None
    signal_strength: int | None
    channel: int | None
    sequence_number: int | None
    fragment_number: int | None
    retry_flag: int
    protected_flag: int
    to_ds: int
    from_ds: int
    duration: int | None
    frame_length: int | None
    reason_code: int | None
    eapol_present: int

    def as_csv_row(self) -> dict[str, str | float | int | None]:
        return {
            "Timestamp": self.timestamp,
            "Timestamp Epoch": self.timestamp_epoch,
            "Packet Type": self.packet_type,
            "Source MAC": self.source_mac,
            "Destination MAC": self.destination_mac,
            "BSSID": self.bssid,
            "SSID": self.ssid,
            "Frame Type": self.frame_type,
            "Frame Type ID": self.frame_type_id,
            "Frame Subtype ID": self.frame_subtype_id,
            "Signal Strength": self.signal_strength,
            "Channel": self.channel,
            "Sequence Number": self.sequence_number,
            "Fragment Number": self.fragment_number,
            "Retry Flag": self.retry_flag,
            "Protected Flag": self.protected_flag,
            "To DS": self.to_ds,
            "From DS": self.from_ds,
            "Duration": self.duration,
            "Frame Length": self.frame_length,
            "Reason Code": self.reason_code,
            "EAPOL Present": self.eapol_present,
        }


class PacketAnalyzer:
    """Parse useful 802.11 frames without attack classification."""

    def analyze_packet(
        self,
        packet: Any,
        capture_channel: int | None = None,
    ) -> PacketAnalysis | None:

        if not packet.haslayer(Dot11):
            return None

        dot11 = packet[Dot11]

        packet_type = self._classify_packet(dot11)

        if packet_type is None:
            return None

        fcfield = self._safe_int(getattr(dot11, "FCfield", 0)) or 0
        to_ds = 1 if fcfield & 0x01 else 0
        from_ds = 1 if fcfield & 0x02 else 0

        if to_ds == 0 and from_ds == 0:
            raw_source = getattr(dot11, "addr2", None)
            raw_destination = getattr(dot11, "addr1", None)
        elif to_ds == 1 and from_ds == 0:
            raw_source = getattr(dot11, "addr2", None)
            raw_destination = getattr(dot11, "addr1", None)
        elif to_ds == 0 and from_ds == 1:
            raw_source = getattr(dot11, "addr3", None)
            raw_destination = getattr(dot11, "addr1", None)
        else:  # to_ds == 1 and from_ds == 1 (WDS)
            raw_source = getattr(dot11, "addr4", None)
            raw_destination = getattr(dot11, "addr3", None)

        source_mac = self._normalize_mac(raw_source)
        destination_mac = self._normalize_mac(raw_destination)

        bssid = self._extract_bssid(dot11)

        frame_type = self._frame_type_name(
            dot11.type
        )

        raw_signal = getattr(
            packet,
            "dBm_AntSignal",
            None,
        )

        now = time.time()
        sequence_control = self._safe_int(getattr(dot11, "SC", None))
        sequence_number = None
        fragment_number = None

        if sequence_control is not None:
            fragment_number = sequence_control & 0xF
            sequence_number = (sequence_control >> 4) & 0xFFF

        return PacketAnalysis(
            timestamp=datetime.fromtimestamp(now).strftime("%H:%M:%S"),
            timestamp_epoch=now,
            packet_type=packet_type,
            source_mac=source_mac,
            destination_mac=destination_mac,
            bssid=bssid,
            ssid=self._extract_ssid(packet),
            frame_type=frame_type,
            frame_type_id=self._safe_int(getattr(dot11, "type", None)),
            frame_subtype_id=self._safe_int(getattr(dot11, "subtype", None)),
            signal_strength=self._safe_int(raw_signal),
            channel=self._safe_int(capture_channel),
            sequence_number=sequence_number,
            fragment_number=fragment_number,
            retry_flag=1 if fcfield & 0x08 else 0,
            protected_flag=1 if fcfield & 0x40 else 0,
            to_ds=to_ds,
            from_ds=from_ds,
            duration=self._safe_int(getattr(dot11, "ID", None)),
            frame_length=self._safe_packet_length(packet),
            reason_code=self._extract_reason_code(packet),
            eapol_present=1 if packet.haslayer(EAPOL) else 0,
        )

    @staticmethod
    def _classify_packet(
        dot11: Dot11,
    ) -> str | None:

        # Management frames
        if dot11.type == 0:
            subtype_map = {
                0: "Association Request",
                1: "Association Response",
                2: "Reassociation Request",
                3: "Reassociation Response",
                4: "Probe Request",
                5: "Probe Response",
                8: "Beacon",
                10: "Disassociation",
                11: "Authentication",
                12: "Deauthentication",
                13: "Action",
            }

            return subtype_map.get(
                dot11.subtype,
                "Management",
            )

        # Control frames
        if dot11.type == 1:
            return "Control"

        # Data frames
        if dot11.type == 2:
            return "Data"

        return None

    def _extract_bssid(
        self,
        dot11: Dot11,
    ) -> str:
        bssid = extract_reliable_bssid(dot11)
        if bssid:
            return bssid

        if dot11.type == 0 and dot11.subtype == 4:
            return "Broadcast"

        return "Unknown"

    @staticmethod
    def _normalize_mac(
        mac_address: str | None,
    ) -> str:

        if not mac_address:
            return "Unknown"

        if mac_address.lower() == (
            "ff:ff:ff:ff:ff:ff"
        ):
            return "Broadcast"

        return mac_address.upper()

    @staticmethod
    def _extract_ssid(packet: Any) -> str | None:
        element = packet.getlayer(Dot11Elt)

        while element is not None:
            if getattr(element, "ID", None) == 0:
                ssid_bytes = getattr(element, "info", b"")

                if isinstance(ssid_bytes, bytes):
                    return ssid_bytes.decode("utf-8", errors="replace")

                return str(ssid_bytes)

            element = element.payload.getlayer(Dot11Elt)

        return None

    @staticmethod
    def _extract_reason_code(packet: Any) -> int | None:
        for layer in (Dot11Deauth, Dot11Disas):
            if packet.haslayer(layer):
                reason_code = getattr(packet[layer], "reason", None)
                return PacketAnalyzer._safe_int(reason_code)

        return None

    @staticmethod
    def _safe_int(value: Any) -> int | None:
        if isinstance(value, bool):
            return None
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return None

    @staticmethod
    def _safe_packet_length(packet: Any) -> int | None:
        try:
            return len(packet)
        except TypeError:
            return None

    @staticmethod
    def _frame_type_name(
        frame_type: int,
    ) -> str:

        return {
            0: "Management",
            1: "Control",
            2: "Data",
            3: "Extension",
        }.get(
            frame_type,
            "Unknown",
        )
