"""Unit and regression tests for 802.11 PacketAnalyzer."""

from __future__ import annotations

import math
from pathlib import Path
import sys

from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Deauth

BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from packet_capture.packet_analyzer import (
    PacketAnalyzer,
    extract_reliable_bssid,
    is_frame_for_bssid,
)


def test_mac_mapping_tods0_fromds0_management():
    """ToDS=0, FromDS=0: source=addr2, destination=addr1."""
    analyzer = PacketAnalyzer()
    pkt = Dot11(
        type=0,
        subtype=8,  # Beacon
        FCfield=0x00,
        addr1="ff:ff:ff:ff:ff:ff",  # Destination (Broadcast)
        addr2="00:11:22:33:44:55",  # Source (Transmitter / AP)
        addr3="00:11:22:33:44:55",  # BSSID
    )
    analysis = analyzer.analyze_packet(pkt)
    assert analysis is not None
    assert analysis.source_mac == "00:11:22:33:44:55"
    assert analysis.destination_mac == "Broadcast"
    assert analysis.bssid == "00:11:22:33:44:55"
    assert analysis.to_ds == 0
    assert analysis.from_ds == 0


def test_mac_mapping_tods0_fromds0_ibss_data():
    """ToDS=0, FromDS=0 in Data frame: source=addr2, destination=addr1."""
    analyzer = PacketAnalyzer()
    pkt = Dot11(
        type=2,
        subtype=0,  # Data
        FCfield=0x00,
        addr1="AA:BB:CC:DD:EE:01",  # Destination (Receiver)
        addr2="AA:BB:CC:DD:EE:02",  # Source (Transmitter)
        addr3="AA:BB:CC:DD:EE:03",  # BSSID
    )
    analysis = analyzer.analyze_packet(pkt)
    assert analysis is not None
    assert analysis.source_mac == "AA:BB:CC:DD:EE:02"
    assert analysis.destination_mac == "AA:BB:CC:DD:EE:01"
    assert analysis.bssid == "AA:BB:CC:DD:EE:03"
    assert analysis.to_ds == 0
    assert analysis.from_ds == 0


def test_mac_mapping_tods1_fromds0_uplink_data():
    """ToDS=1, FromDS=0 (Uplink): source=addr2, destination=addr1."""
    analyzer = PacketAnalyzer()
    pkt = Dot11(
        type=2,
        subtype=0,
        FCfield=0x01,  # ToDS=1, FromDS=0
        addr1="00:11:22:33:44:55",  # RA / AP BSSID
        addr2="AA:BB:CC:11:22:33",  # SA / Client STA
        addr3="AA:BB:CC:99:88:77",  # DA / Gateway
    )
    analysis = analyzer.analyze_packet(pkt)
    assert analysis is not None
    assert analysis.source_mac == "AA:BB:CC:11:22:33"
    assert analysis.destination_mac == "00:11:22:33:44:55"
    assert analysis.bssid == "00:11:22:33:44:55"
    assert analysis.to_ds == 1
    assert analysis.from_ds == 0


def test_mac_mapping_tods0_fromds1_downlink_data():
    """ToDS=0, FromDS=1 (Downlink): source=addr3, destination=addr1."""
    analyzer = PacketAnalyzer()
    pkt = Dot11(
        type=2,
        subtype=0,
        FCfield=0x02,  # ToDS=0, FromDS=1
        addr1="AA:BB:CC:11:22:33",  # DA / Client STA
        addr2="00:11:22:33:44:55",  # TA / AP BSSID
        addr3="AA:BB:CC:99:88:77",  # SA / Original Source
    )
    analysis = analyzer.analyze_packet(pkt)
    assert analysis is not None
    # Crucial correction: source_mac must be addr3 (SA), NOT addr2 (AP)!
    assert analysis.source_mac == "AA:BB:CC:99:88:77"
    assert analysis.destination_mac == "AA:BB:CC:11:22:33"
    assert analysis.bssid == "00:11:22:33:44:55"
    assert analysis.to_ds == 0
    assert analysis.from_ds == 1


def test_mac_mapping_tods1_fromds1_wds_with_addr4():
    """ToDS=1, FromDS=1 (WDS): source=addr4, destination=addr3."""
    analyzer = PacketAnalyzer()
    pkt = Dot11(
        type=2,
        subtype=0,
        FCfield=0x03,  # ToDS=1, FromDS=1
        addr1="AA:11:11:11:11:11",  # RA
        addr2="AA:22:22:22:22:22",  # TA
        addr3="AA:33:33:33:33:33",  # DA
        addr4="AA:44:44:44:44:44",  # SA
    )
    analysis = analyzer.analyze_packet(pkt)
    assert analysis is not None
    # Crucial correction: source_mac must be addr4 (SA), destination_mac must be addr3 (DA)
    assert analysis.source_mac == "AA:44:44:44:44:44"
    assert analysis.destination_mac == "AA:33:33:33:33:33"
    assert analysis.to_ds == 1
    assert analysis.from_ds == 1


def test_mac_mapping_tods1_fromds1_wds_without_addr4_never_guesses():
    """ToDS=1, FromDS=1: if addr4 is absent, source_mac must be Unknown; never guess."""
    analyzer = PacketAnalyzer()
    # Create Dot11 with explicit addr4=None
    pkt = Dot11(
        type=2,
        subtype=0,
        FCfield=0x03,
        addr1="AA:11:11:11:11:11",
        addr2="AA:22:22:22:22:22",
        addr3="AA:33:33:33:33:33",
        addr4=None,
    )
    analysis = analyzer.analyze_packet(pkt)
    assert analysis is not None
    assert analysis.source_mac == "Unknown"
    assert analysis.destination_mac == "AA:33:33:33:33:33"

    # Also test when addr3 is absent/None: destination_mac must be Unknown, never guessed
    pkt_no_addr3 = Dot11(
        type=2,
        subtype=0,
        FCfield=0x03,
        addr1="AA:11:11:11:11:11",
        addr2="AA:22:22:22:22:22",
        addr3=None,
        addr4="AA:44:44:44:44:44",
    )
    analysis2 = analyzer.analyze_packet(pkt_no_addr3)
    assert analysis2 is not None
    assert analysis2.source_mac == "AA:44:44:44:44:44"
    assert analysis2.destination_mac == "Unknown"


def test_signal_strength_defensive_parsing():
    """Defensive signal strength parsing does not crash on malformed inputs."""
    analyzer = PacketAnalyzer()
    base_pkt = Dot11(
        type=0,
        subtype=8,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2="00:11:22:33:44:55",
        addr3="00:11:22:33:44:55",
    )

    # Valid integer
    base_pkt.dBm_AntSignal = -65
    res1 = analyzer.analyze_packet(base_pkt)
    assert res1 is not None and res1.signal_strength == -65

    # String integer
    base_pkt.dBm_AntSignal = "-72"
    res2 = analyzer.analyze_packet(base_pkt)
    assert res2 is not None and res2.signal_strength == -72

    # Float signal
    base_pkt.dBm_AntSignal = -80.4
    res3 = analyzer.analyze_packet(base_pkt)
    assert res3 is not None and res3.signal_strength == -80

    # Malformed values that would previously crash int()
    for malformed in ["invalid_str", None, float("nan"), float("inf"), True, False, [1, 2], b"\x00"]:
        base_pkt.dBm_AntSignal = malformed
        res = analyzer.analyze_packet(base_pkt)
        assert res is not None
        assert res.signal_strength is None, f"Expected None for malformed signal {malformed!r}, got {res.signal_strength}"


def test_probe_request_exclusion():
    """Probe requests (subtype 4) are excluded from authoritative BSSID attribution."""
    # Wildcard probe request
    wildcard_pr = Dot11(
        type=0,
        subtype=4,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2="AA:BB:CC:11:22:33",
        addr3="ff:ff:ff:ff:ff:ff",
    )
    assert extract_reliable_bssid(wildcard_pr) is None
    assert is_frame_for_bssid(wildcard_pr, "00:11:22:33:44:55") is False
    assert is_frame_for_bssid(wildcard_pr, "AA:BB:CC:11:22:33") is False

    # Directed probe request (contains target AP MAC in addr3)
    directed_pr = Dot11(
        type=0,
        subtype=4,
        addr1="ff:ff:ff:ff:ff:ff",
        addr2="AA:BB:CC:11:22:33",
        addr3="00:11:22:33:44:55",
    )
    # Even directed probe requests must return None / False
    assert extract_reliable_bssid(directed_pr) is None
    assert is_frame_for_bssid(directed_pr, "00:11:22:33:44:55") is False
