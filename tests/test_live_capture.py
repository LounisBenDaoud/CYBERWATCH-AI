"""Flow extraction tests: direction attribution and the response-first flip.

Windows raw sockets can deliver the server's response before the client's
SYN copy, which used to key flows server->client. These tests pin both packet
orders to the client->server attribution.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.utils.live_capture import LiveTrafficFeatureExtractor, ParsedPacket

CLIENT = "192.168.28.128"
SERVER = "192.168.28.1"
CLIENT_PORT = 40001
SERVER_PORT = 8090


def packet(src: str, dst: str, src_port: int, dst_port: int, flags: str, payload: bytes, ts: float) -> ParsedPacket:
    return ParsedPacket(
        timestamp=ts,
        src_ip=src,
        dst_ip=dst,
        protocol_name="tcp",
        protocol_number=6,
        src_port=src_port,
        dst_port=dst_port,
        packet_length=40 + len(payload),
        payload_length=len(payload),
        transport_header_length=20,
        tcp_flags=flags,
        application_payload=payload,
    )


def connection_packets(response_first: bool) -> list[ParsedPacket]:
    syn = packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, "S", b"", 0)
    syn_ack = packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, "SA", b"", 0)
    request = packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, "PA", b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n", 0)
    response = packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, "PA", b"HTTP/1.0 404 Not Found\r\n\r\n", 0)
    fin = packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, "FA", b"", 0)
    base = [syn, syn_ack, request, response, fin]
    if response_first:
        base = [syn_ack, syn, request, response, fin]
    return base


def feed(extractor: LiveTrafficFeatureExtractor, packets: list[ParsedPacket]) -> list[dict]:
    emitted = []
    for offset, pkt in enumerate(packets):
        pkt.timestamp = 1000.0 + offset * 0.01
        result = extractor.observe_packet(pkt)
        if result is not None:
            emitted.append(result)
    return emitted


def test_in_order_flow_attribution():
    extractor = LiveTrafficFeatureExtractor()
    emitted = feed(extractor, connection_packets(response_first=False))
    assert emitted, "expected at least one emitted snapshot"
    for event in emitted:
        assert event["display"]["src_ip"] == CLIENT
        assert event["display"]["dst_ip"] == SERVER


def test_response_first_flow_is_rekeyed_to_client():
    extractor = LiveTrafficFeatureExtractor()
    emitted = feed(extractor, connection_packets(response_first=True))
    assert emitted, "expected at least one emitted snapshot"
    for event in emitted:
        assert event["display"]["src_ip"] == CLIENT, "flow was left in the server->client direction"
        assert event["display"]["dst_ip"] == SERVER


def test_http_rule_direction_both_orders():
    for response_first in (False, True):
        extractor = LiveTrafficFeatureExtractor()
        packets = connection_packets(response_first=response_first)
        # Second suspicious request so the 2-hit signature threshold is met.
        extra_syn = packet(CLIENT, SERVER, CLIENT_PORT + 1, SERVER_PORT, "S", b"", 0)
        extra_req = packet(CLIENT, SERVER, CLIENT_PORT + 1, SERVER_PORT, "PA", b"GET /.git HTTP/1.1\r\nHost: x\r\n\r\n", 0)
        packets = packets + [extra_syn, extra_req]
        emitted = feed(extractor, packets)
        detections = [e for e in emitted if e.get("detection")]
        assert detections, f"no rule fired (response_first={response_first})"
        assert detections[0]["detection"]["rule_id"] == "suspicious-http-probes"
        assert detections[0]["display"]["src_ip"] == CLIENT
        assert detections[0]["display"]["dst_ip"] == SERVER


def test_act_data_pkt_fwd_reset_after_flip():
    extractor = LiveTrafficFeatureExtractor()
    t = 1000.0
    # Response with payload arrives first and is counted as forward data.
    extractor.observe_packet(packet(SERVER, CLIENT, SERVER_PORT, CLIENT_PORT, "PA", b"HTTP/1.0 200 OK\r\n\r\n", t))
    flow = extractor.flows[(SERVER, CLIENT, 6, SERVER_PORT, CLIENT_PORT)]
    assert flow.act_data_pkt_fwd == 1
    # The late SYN flips the flow; the server-side payload must no longer count
    # as forward data.
    extractor.observe_packet(packet(CLIENT, SERVER, CLIENT_PORT, SERVER_PORT, "S", b"", t + 0.01))
    flow = extractor.flows[(CLIENT, SERVER, 6, CLIENT_PORT, SERVER_PORT)]
    assert flow.act_data_pkt_fwd == 0
