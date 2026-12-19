"""Behavior detector rule tests.

These mirror the live Kali attack suite: each test drives the detector with
synthetic packets at controlled timestamps and asserts the exact rule that
should fire, including the cooldown-fallthrough behavior so a rule on
cooldown cannot swallow lower-priority checks for the same packet.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.utils.behavior_detector import LiveBehaviorDetector
from backend.utils.live_capture import ParsedPacket

ATTACKER = "192.168.28.128"
TARGET = "192.168.28.1"


def syn_packet(dst_port: int, ts: float, src_port: int = 40000) -> ParsedPacket:
    return ParsedPacket(
        timestamp=ts,
        src_ip=ATTACKER,
        dst_ip=TARGET,
        protocol_name="tcp",
        protocol_number=6,
        src_port=src_port,
        dst_port=dst_port,
        packet_length=60,
        payload_length=0,
        transport_header_length=20,
        tcp_flags="S",
    )


def http_packet(dst_port: int, path: str, ts: float) -> ParsedPacket:
    payload = f"GET {path} HTTP/1.1\r\nHost: {TARGET}\r\n\r\n".encode()
    return ParsedPacket(
        timestamp=ts,
        src_ip=ATTACKER,
        dst_ip=TARGET,
        protocol_name="tcp",
        protocol_number=6,
        src_port=40001,
        dst_port=dst_port,
        packet_length=40 + len(payload),
        payload_length=len(payload),
        transport_header_length=20,
        tcp_flags="PA",
        application_payload=payload,
    )


def exploit_packet(ts: float) -> ParsedPacket:
    payload = b"() { :; }; echo shellshock"
    return ParsedPacket(
        timestamp=ts,
        src_ip=ATTACKER,
        dst_ip=TARGET,
        protocol_name="tcp",
        protocol_number=6,
        src_port=40002,
        dst_port=8080,
        packet_length=40 + len(payload),
        payload_length=len(payload),
        transport_header_length=20,
        tcp_flags="PA",
        application_payload=payload,
    )


def run_detection(detector: LiveBehaviorDetector, packet: ParsedPacket):
    return detector.observe_packet(packet)


def test_port_scan_fires_on_12_unique_ports():
    detector = LiveBehaviorDetector()
    detection = None
    for port in range(1, 13):
        detection = run_detection(detector, syn_packet(port, 1000.0 + port * 0.1, src_port=50000 + port))
        if detection is not None:
            break
    assert detection is not None
    assert detection.classification == "PortScan"
    assert detection.rule_id == "vertical-port-scan"
    assert detection.evidence_score == pytest.approx(96.0)


def test_brute_force_requires_8_attempts_on_one_port():
    detector = LiveBehaviorDetector()
    for attempt in range(7):
        assert run_detection(detector, syn_packet(22, 1000.0 + attempt * 0.5, src_port=41000 + attempt)) is None
    detection = run_detection(detector, syn_packet(22, 1003.5, src_port=41007))
    assert detection is not None
    assert detection.rule_id == "repeated-auth-connections"
    assert detection.classification == "BruteForce"


def test_brute_force_not_swallowed_by_scan_cooldown():
    # Regression: a port scan on cooldown must not prevent the brute-force
    # check from running for auth-port SYNs inside the scan window.
    detector = LiveBehaviorDetector()
    t = 1000.0
    for port in range(1, 13):
        t += 0.05
        run_detection(detector, syn_packet(port, t, src_port=50000 + port))
    # The 12th SYN triggered the port scan; now hammer port 22 immediately.
    brute = None
    for attempt in range(8):
        t += 0.2
        brute = run_detection(detector, syn_packet(22, t, src_port=41000 + attempt)) or brute
    assert brute is not None, "BruteForce was swallowed by the scan cooldown"
    assert brute.rule_id == "repeated-auth-connections"


def test_botnet_beacon_needs_six_attempts_over_four_seconds():
    detector = LiveBehaviorDetector()
    # Five fast attempts must not fire (retransmissions/repeats get ignored).
    for attempt in range(5):
        assert run_detection(detector, syn_packet(4444, 1000.0 + attempt * 0.2, src_port=42000 + attempt)) is None
    # A sixth attempt at +4.0s span satisfies the threshold and the span.
    detection = run_detection(detector, syn_packet(4444, 1004.0, src_port=42005))
    assert detection is not None
    assert detection.rule_id == "repeated-c2-beacon"
    assert detection.evidence["distinct_source_ports"] == 6


def test_dos_syn_rate_spike_fires_at_250_syns():
    detector = LiveBehaviorDetector()
    detection = None
    for attempt in range(251):
        detection = run_detection(detector, syn_packet(80, 1000.0 + attempt * 0.005, src_port=43000 + attempt)) or detection
    assert detection is not None
    assert detection.rule_id == "syn-rate-spike"
    assert detection.evidence["syns_3s"] == 250


def test_packet_rate_not_swallowed_by_syn_cooldown():
    # Regression: once syn-rate-spike fires and cools down, further SYNs to the
    # same destination must still reach the packet-rate check.
    detector = LiveBehaviorDetector()
    for attempt in range(300):
        run_detection(detector, syn_packet(80, 1000.0 + attempt * 0.005, src_port=43000 + attempt))
    # syn-rate-spike already fired at attempt 250 and is on cooldown now.
    # Keep sending SYNs until the per-source activity count crosses 600.
    spike = None
    for attempt in range(301, 700):
        spike = run_detection(detector, syn_packet(80, 1000.0 + attempt * 0.005, src_port=43000 + attempt)) or spike
    assert spike is not None, "packet-rate-spike was swallowed by the syn cooldown"
    assert spike.rule_id == "packet-rate-spike"


def test_web_attack_not_swallowed_by_exploit_cooldown():
    # Regression: an Exploit alert on cooldown must not stop the HTTP rule
    # from observing suspicious requests on the same packet stream.
    detector = LiveBehaviorDetector()
    exploit = run_detection(detector, exploit_packet(1000.0))
    assert exploit is not None and exploit.rule_id == "known-exploit-probe"
    web = None
    web = run_detection(detector, http_packet(8080, "/.env", 1000.5)) or web
    web = run_detection(detector, http_packet(8080, "/etc/passwd", 1001.0)) or web
    assert web is not None, "WebAttack was swallowed by the exploit cooldown"
    assert web.rule_id == "suspicious-http-probes"


def test_cooldown_suppresses_duplicate_alerts():
    detector = LiveBehaviorDetector()
    # First hit alone is below the 2-hit threshold, second fires the rule.
    assert run_detection(detector, http_packet(8080, "/.env", 1000.0)) is None
    first = run_detection(detector, http_packet(8080, "/.git", 1000.5))
    second = run_detection(detector, http_packet(8080, "/phpmyadmin", 1001.0))
    assert first is not None
    assert second is None, "cooldown failed to suppress a duplicate alert"
