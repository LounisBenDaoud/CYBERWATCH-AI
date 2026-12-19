from __future__ import annotations

import asyncio
import os
import queue
import socket
import struct
import threading
import time
from collections.abc import Sequence
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from backend.config import (
    CAPTURE_QUEUE_MAXSIZE,
    CAPTURE_RATE_LIMIT_SECONDS,
    INFERENCE_BATCH_INTERVAL_SECONDS,
    PERFORMANCE_MODE,
)
from backend.utils.behavior_detector import LiveBehaviorDetector
from model.preprocess import ACTIVE_IDLE_GAP_SECONDS, protocol_name_to_number

SERVICE_PORT_MAP = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    587: "smtp-submission",
    993: "imaps",
    995: "pop3s",
    3306: "mysql",
    3389: "rdp",
    8080: "http-alt",
    8443: "https-alt",
}
FLOW_IDLE_TIMEOUT_SECONDS = 60.0
EMIT_INTERVAL_SECONDS = 2.0
DHCP_PORTS = {67, 68}
UNSPECIFIED_IPV4 = "0.0.0.0"
LIMITED_BROADCAST_IPV4 = "255.255.255.255"


@dataclass(slots=True)
class ParsedPacket:
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol_name: str
    protocol_number: int
    src_port: int
    dst_port: int
    packet_length: int
    payload_length: int
    transport_header_length: int
    tcp_flags: str = ""
    tcp_window_size: int = 0
    application_payload: bytes = b""


@dataclass(slots=True)
class FlowState:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol_name: str
    protocol_number: int
    service: str
    start_ts: float
    last_seen_ts: float
    packet_timestamps: list[float] = field(default_factory=list)
    forward_timestamps: list[float] = field(default_factory=list)
    backward_timestamps: list[float] = field(default_factory=list)
    forward_lengths: list[int] = field(default_factory=list)
    backward_lengths: list[int] = field(default_factory=list)
    all_lengths: list[int] = field(default_factory=list)
    forward_header_length: int = 0
    backward_header_length: int = 0
    fwd_psh_flags: int = 0
    bwd_psh_flags: int = 0
    fin_flag_count: int = 0
    syn_flag_count: int = 0
    rst_flag_count: int = 0
    psh_flag_count: int = 0
    ack_flag_count: int = 0
    urg_flag_count: int = 0
    init_window_forward: int = 0
    init_window_backward: int = 0
    act_data_pkt_fwd: int = 0
    current_active_start_ts: float = 0.0
    last_packet_ts: float = 0.0
    active_periods_us: list[float] = field(default_factory=list)
    idle_periods_us: list[float] = field(default_factory=list)
    response_seen: bool = False
    last_emit_ts: float = 0.0
    terminated: bool = False
    started_by_syn: bool = False


def _sequence_stats(values: Sequence[float | int]) -> tuple[float, float, float, float]:
    if not values:
        return 0.0, 0.0, 0.0, 0.0

    float_values = [float(value) for value in values]
    mean_value = sum(float_values) / len(float_values)
    variance = (
        sum((value - mean_value) ** 2 for value in float_values) / len(float_values)
        if len(float_values) > 1
        else 0.0
    )
    return (
        min(float_values),
        max(float_values),
        mean_value,
        variance ** 0.5,
    )


def _variance(values: Sequence[float | int]) -> float:
    if len(values) <= 1:
        return 0.0
    mean_value = sum(float(value) for value in values) / len(values)
    return sum((float(value) - mean_value) ** 2 for value in values) / len(values)


def _iat_metrics(timestamps: list[float]) -> dict[str, float]:
    if len(timestamps) <= 1:
        return {
            "total": 0.0,
            "mean": 0.0,
            "std": 0.0,
            "max": 0.0,
            "min": 0.0,
        }

    intervals_us = [
        max((current - previous) * 1_000_000.0, 0.0)
        for previous, current in zip(timestamps, timestamps[1:])
    ]
    min_value, max_value, mean_value, std_value = _sequence_stats(intervals_us)
    return {
        "total": float(sum(intervals_us)),
        "mean": float(mean_value),
        "std": float(std_value),
        "max": float(max_value),
        "min": float(min_value),
    }


class LiveTrafficFeatureExtractor:
    def __init__(self) -> None:
        self.flows: dict[tuple[str, str, int, int, int], FlowState] = {}
        self._behavior_detector: LiveBehaviorDetector = LiveBehaviorDetector()

    def observe_packet(self, packet: ParsedPacket) -> dict[str, Any] | None:
        if _is_dhcp_bootstrap_broadcast(packet):
            return None

        self._prune_flows(packet.timestamp)
        detection = self._behavior_detector.observe_packet(packet)
        flow, direction = self._get_or_create_flow(packet)
        self._update_flow(flow, packet, direction)

        last_snapshot_ts = flow.last_emit_ts or flow.start_ts
        should_emit = (
            detection is not None
            or flow.terminated
            or (packet.protocol_name != "tcp" and flow.last_emit_ts == 0.0)
            or packet.timestamp - last_snapshot_ts >= EMIT_INTERVAL_SECONDS
        )
        if not should_emit:
            return None

        flow.last_emit_ts = packet.timestamp
        extracted: dict[str, Any] = {
            "features": self._build_feature_payload(flow),
            "display": {
                "src_ip": flow.src_ip,
                "dst_ip": flow.dst_ip,
                "protocol": flow.protocol_name.upper(),
                "service": flow.service,
            },
        }
        if detection is not None:
            extracted["detection"] = detection.to_dict()
        return extracted

    def _get_or_create_flow(self, packet: ParsedPacket) -> tuple[FlowState, str]:
        current_key = (
            packet.src_ip,
            packet.dst_ip,
            packet.protocol_number,
            packet.src_port,
            packet.dst_port,
        )
        reverse_key = (
            packet.dst_ip,
            packet.src_ip,
            packet.protocol_number,
            packet.dst_port,
            packet.src_port,
        )

        if reverse_key in self.flows:
            flow = self.flows[reverse_key]
            flow.response_seen = True
            if _is_initial_syn(packet) and not flow.started_by_syn:
                # The response packets can reach the raw socket before the client's
                # SYN copy does, creating the flow in the server->client direction.
                # Re-key it so the connection initiator is the flow source.
                del self.flows[reverse_key]
                _flip_flow(flow)
                flow.started_by_syn = True
                flow.service = self._resolve_service(flow.src_port, flow.dst_port)
                self.flows[current_key] = flow
                return flow, "forward"
            return flow, "backward"

        flow = self.flows.get(current_key)
        if flow is not None:
            return flow, "forward"

        service = self._resolve_service(packet.src_port, packet.dst_port)
        flow = FlowState(
            src_ip=packet.src_ip,
            dst_ip=packet.dst_ip,
            src_port=packet.src_port,
            dst_port=packet.dst_port,
            protocol_name=packet.protocol_name,
            protocol_number=packet.protocol_number,
            service=service,
            start_ts=packet.timestamp,
            last_seen_ts=packet.timestamp,
            current_active_start_ts=packet.timestamp,
            last_packet_ts=packet.timestamp,
            started_by_syn=_is_initial_syn(packet),
        )
        self.flows[current_key] = flow
        return flow, "forward"

    def _update_flow(self, flow: FlowState, packet: ParsedPacket, direction: str) -> None:
        flow.last_seen_ts = packet.timestamp
        flow.service = self._resolve_service(packet.src_port, packet.dst_port)
        self._track_active_idle(flow, packet.timestamp)

        packet_length = max(packet.packet_length, 0)
        flow.packet_timestamps.append(packet.timestamp)
        flow.all_lengths.append(packet_length)

        if direction == "forward":
            flow.forward_timestamps.append(packet.timestamp)
            flow.forward_lengths.append(packet_length)
            flow.forward_header_length += packet.transport_header_length
            if packet.tcp_window_size and flow.init_window_forward == 0:
                flow.init_window_forward = packet.tcp_window_size
            if packet.payload_length > 0:
                flow.act_data_pkt_fwd += 1
            if "P" in packet.tcp_flags:
                flow.fwd_psh_flags += 1
        else:
            flow.backward_timestamps.append(packet.timestamp)
            flow.backward_lengths.append(packet_length)
            flow.backward_header_length += packet.transport_header_length
            if packet.tcp_window_size and flow.init_window_backward == 0:
                flow.init_window_backward = packet.tcp_window_size
            if "P" in packet.tcp_flags:
                flow.bwd_psh_flags += 1

        if "F" in packet.tcp_flags:
            flow.fin_flag_count += 1
            flow.terminated = True
        if "S" in packet.tcp_flags:
            flow.syn_flag_count += 1
        if "R" in packet.tcp_flags:
            flow.rst_flag_count += 1
            flow.terminated = True
        if "P" in packet.tcp_flags:
            flow.psh_flag_count += 1
        if "A" in packet.tcp_flags:
            flow.ack_flag_count += 1
        if "U" in packet.tcp_flags:
            flow.urg_flag_count += 1

    def _track_active_idle(self, flow: FlowState, timestamp: float) -> None:
        if flow.last_packet_ts == 0.0:
            flow.current_active_start_ts = timestamp
            flow.last_packet_ts = timestamp
            return

        gap_seconds = max(timestamp - flow.last_packet_ts, 0.0)
        if gap_seconds > ACTIVE_IDLE_GAP_SECONDS:
            active_duration_us = max(
                (flow.last_packet_ts - flow.current_active_start_ts) * 1_000_000.0,
                0.0,
            )
            if active_duration_us > 0.0:
                flow.active_periods_us.append(active_duration_us)
            flow.idle_periods_us.append(gap_seconds * 1_000_000.0)
            flow.current_active_start_ts = timestamp

        flow.last_packet_ts = timestamp

    def _build_feature_payload(self, flow: FlowState) -> dict[str, float]:
        flow_duration_us = max((flow.last_seen_ts - flow.start_ts) * 1_000_000.0, 0.0)
        total_fwd_packets = len(flow.forward_timestamps)
        total_bwd_packets = len(flow.backward_timestamps)
        total_packets = len(flow.packet_timestamps)
        total_fwd_length = float(sum(flow.forward_lengths))
        total_bwd_length = float(sum(flow.backward_lengths))
        total_bytes = total_fwd_length + total_bwd_length
        flow_duration_seconds = max(flow_duration_us / 1_000_000.0, 0.001)

        fwd_min, fwd_max, fwd_mean, fwd_std = _sequence_stats(flow.forward_lengths)
        bwd_min, bwd_max, bwd_mean, bwd_std = _sequence_stats(flow.backward_lengths)
        packet_min, packet_max, packet_mean, packet_std = _sequence_stats(flow.all_lengths)
        packet_variance = _variance(flow.all_lengths)
        flow_iat = _iat_metrics(flow.packet_timestamps)
        fwd_iat = _iat_metrics(flow.forward_timestamps)
        bwd_iat = _iat_metrics(flow.backward_timestamps)

        active_periods = flow.active_periods_us.copy()
        if flow.last_packet_ts > 0.0 and flow.current_active_start_ts > 0.0:
            active_periods.append(
                max((flow.last_packet_ts - flow.current_active_start_ts) * 1_000_000.0, 0.0)
            )
        active_min, active_max, active_mean, active_std = _sequence_stats(active_periods)
        idle_min, idle_max, idle_mean, idle_std = _sequence_stats(flow.idle_periods_us)

        return {
            "Destination Port": float(flow.dst_port),
            "Protocol": float(flow.protocol_number),
            "Flow Duration": float(flow_duration_us),
            "Total Fwd Packets": float(total_fwd_packets),
            "Total Backward Packets": float(total_bwd_packets),
            "Total Length of Fwd Packets": float(total_fwd_length),
            "Total Length of Bwd Packets": float(total_bwd_length),
            "Fwd Packet Length Max": float(fwd_max),
            "Fwd Packet Length Min": float(fwd_min),
            "Fwd Packet Length Mean": float(fwd_mean),
            "Fwd Packet Length Std": float(fwd_std),
            "Bwd Packet Length Max": float(bwd_max),
            "Bwd Packet Length Min": float(bwd_min),
            "Bwd Packet Length Mean": float(bwd_mean),
            "Bwd Packet Length Std": float(bwd_std),
            "Flow Bytes/s": float(total_bytes / flow_duration_seconds),
            "Flow Packets/s": float(total_packets / flow_duration_seconds),
            "Flow IAT Mean": flow_iat["mean"],
            "Flow IAT Std": flow_iat["std"],
            "Flow IAT Max": flow_iat["max"],
            "Flow IAT Min": flow_iat["min"],
            "Fwd IAT Total": fwd_iat["total"],
            "Fwd IAT Mean": fwd_iat["mean"],
            "Fwd IAT Std": fwd_iat["std"],
            "Fwd IAT Max": fwd_iat["max"],
            "Fwd IAT Min": fwd_iat["min"],
            "Bwd IAT Total": bwd_iat["total"],
            "Bwd IAT Mean": bwd_iat["mean"],
            "Bwd IAT Std": bwd_iat["std"],
            "Bwd IAT Max": bwd_iat["max"],
            "Bwd IAT Min": bwd_iat["min"],
            "Fwd PSH Flags": float(flow.fwd_psh_flags),
            "Bwd PSH Flags": float(flow.bwd_psh_flags),
            "Fwd Header Length": float(flow.forward_header_length),
            "Bwd Header Length": float(flow.backward_header_length),
            "FIN Flag Count": float(flow.fin_flag_count),
            "SYN Flag Count": float(flow.syn_flag_count),
            "RST Flag Count": float(flow.rst_flag_count),
            "PSH Flag Count": float(flow.psh_flag_count),
            "ACK Flag Count": float(flow.ack_flag_count),
            "URG Flag Count": float(flow.urg_flag_count),
            "Down/Up Ratio": float(total_bwd_packets / max(total_fwd_packets, 1)),
            "Average Packet Size": float(packet_mean),
            "Avg Fwd Segment Size": float(fwd_mean),
            "Avg Bwd Segment Size": float(bwd_mean),
            "Packet Length Max": float(packet_max),
            "Packet Length Min": float(packet_min),
            "Packet Length Mean": float(packet_mean),
            "Packet Length Std": float(packet_std),
            "Packet Length Variance": float(packet_variance),
            "Init_Win_bytes_forward": float(flow.init_window_forward),
            "Init_Win_bytes_backward": float(flow.init_window_backward),
            "act_data_pkt_fwd": float(flow.act_data_pkt_fwd),
            "Active Mean": float(active_mean),
            "Active Std": float(active_std),
            "Active Max": float(active_max),
            "Active Min": float(active_min),
            "Idle Mean": float(idle_mean),
            "Idle Std": float(idle_std),
            "Idle Max": float(idle_max),
            "Idle Min": float(idle_min),
        }

    def _resolve_service(self, src_port: int, dst_port: int) -> str:
        if dst_port in SERVICE_PORT_MAP:
            return SERVICE_PORT_MAP[dst_port]
        if src_port in SERVICE_PORT_MAP:
            return SERVICE_PORT_MAP[src_port]
        return "private"

    def _prune_flows(self, timestamp: float) -> None:
        stale_keys = [
            key
            for key, flow in self.flows.items()
            if timestamp - flow.last_seen_ts > FLOW_IDLE_TIMEOUT_SECONDS
        ]
        for key in stale_keys:
            self.flows.pop(key, None)


def _is_initial_syn(packet: ParsedPacket) -> bool:
    return (
        packet.protocol_name == "tcp"
        and "S" in packet.tcp_flags
        and "A" not in packet.tcp_flags
    )


def _flip_flow(flow: FlowState) -> None:
    """Swap the flow's endpoints and per-direction counters in place."""
    flow.src_ip, flow.dst_ip = flow.dst_ip, flow.src_ip
    flow.src_port, flow.dst_port = flow.dst_port, flow.src_port
    flow.forward_timestamps, flow.backward_timestamps = (
        flow.backward_timestamps,
        flow.forward_timestamps,
    )
    flow.forward_lengths, flow.backward_lengths = flow.backward_lengths, flow.forward_lengths
    flow.forward_header_length, flow.backward_header_length = (
        flow.backward_header_length,
        flow.forward_header_length,
    )
    flow.init_window_forward, flow.init_window_backward = (
        flow.init_window_backward,
        flow.init_window_forward,
    )
    flow.fwd_psh_flags, flow.bwd_psh_flags = flow.bwd_psh_flags, flow.fwd_psh_flags
    # Before the SYN arrived, every packet on this flow came from the server, so
    # the forward payload counter actually holds server-side counts. The flipped
    # forward direction starts with the (payload-less) SYN, so reset it.
    flow.act_data_pkt_fwd = 0


def _is_dhcp_bootstrap_broadcast(packet: ParsedPacket) -> bool:
    """Exclude address-assignment broadcasts from threat inference.

    A DHCP client without an address uses 0.0.0.0 -> 255.255.255.255, and a
    server may answer on the same limited broadcast address. These packets are
    normal infrastructure traffic and their tiny UDP flows do not resemble the
    completed CICIDS2017 flows used to train the model.
    """
    if packet.protocol_name.lower() != "udp":
        return False
    if {int(packet.src_port), int(packet.dst_port)} != DHCP_PORTS:
        return False
    return (
        packet.src_ip == UNSPECIFIED_IPV4
        or packet.dst_ip == LIMITED_BROADCAST_IPV4
    )


class TrafficSourceManager:
    def __init__(self) -> None:
        self.interface = os.getenv("CYBERWATCH_CAPTURE_INTERFACE")
        self.mode = "initializing"
        self.detail = "Preparing traffic source."
        self.packet_count = 0
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=CAPTURE_QUEUE_MAXSIZE)
        self._capture_socket: RawSocketCapture | None = None
        self._extractor = LiveTrafficFeatureExtractor()
        self._state_lock = threading.Lock()
        self.performance_mode = PERFORMANCE_MODE

    def start(self) -> None:
        if self.mode == "live":
            return
        self.stop()
        with self._state_lock:
            self.mode = "initializing"
            self.detail = "Starting live packet capture."
        self._extractor = LiveTrafficFeatureExtractor()
        try:
            self._capture_socket = RawSocketCapture(
                bind_interface=self.interface,
                packet_interval_seconds=CAPTURE_RATE_LIMIT_SECONDS,
                packet_handler=self._handle_packet,
                error_handler=self._capture_failed,
            )
            self._capture_socket.start()
            with self._state_lock:
                if self.mode != "unavailable":
                    self.mode = "live"
                    self.interface = self._capture_socket.bound_interface
                    self.detail = f"Capturing live traffic on interface {self.interface} via raw sockets."
        except Exception as error:
            self.stop()
            self._capture_failed(error)

    def stop(self) -> None:
        with self._state_lock:
            self.mode = "stopped"
            self.detail = "Live packet capture is stopped."
        if self._capture_socket is not None:
            try:
                self._capture_socket.stop()
            except Exception:
                pass
        self._capture_socket = None
        self._discard_pending_packets()

    def _discard_pending_packets(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

    def _capture_failed(self, error: Exception) -> None:
        privileges = "Run PowerShell as Administrator" if os.name == "nt" else "Run with raw-socket capture privileges"
        with self._state_lock:
            self.mode = "unavailable"
            self.detail = f"Live capture unavailable: {error}. {privileges} and verify CYBERWATCH_CAPTURE_INTERFACE."
        self._discard_pending_packets()

    async def next_connection(self, timeout: float | None = None) -> dict[str, Any] | None:
        if self.mode == "live":
            try:
                wait_timeout = timeout if timeout is not None else INFERENCE_BATCH_INTERVAL_SECONDS
                sample = await asyncio.to_thread(self._queue.get, True, max(wait_timeout, 0.05))
                return sample if self.mode == "live" else None
            except queue.Empty:
                return None

        # Keep the feed idle without busy-spinning when capture cannot run.
        await asyncio.sleep(max(timeout if timeout is not None else INFERENCE_BATCH_INTERVAL_SECONDS, 0.05))
        return None

    def status(self) -> dict[str, object]:
        with self._state_lock:
            return {
                "mode": self.mode,
                "interface": self.interface,
                "packet_count": self.packet_count,
                "detail": self.detail,
                "performance_mode": self.performance_mode,
            }

    def _handle_packet(self, packet: ParsedPacket) -> None:
        extracted = self._extractor.observe_packet(packet)
        if extracted is None:
            return

        try:
            self._queue.put_nowait(extracted)
            self.packet_count += 1
        except queue.Full:
            return


class RawSocketCapture:
    def __init__(
        self,
        *,
        bind_interface: str | None,
        packet_interval_seconds: float,
        packet_handler: Any,
        error_handler: Callable[[Exception], None] | None = None,
    ) -> None:
        self.bound_interface = bind_interface
        self.packet_interval_seconds = packet_interval_seconds
        self.packet_handler = packet_handler
        self.error_handler = error_handler
        self._socket: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._last_sampled_at = 0.0

    def start(self) -> None:
        self._socket = self._open_socket()
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._capture_loop,
            name="cyberwatch-capture",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

        if self._socket is not None:
            if os.name == "nt":
                try:
                    self._socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
                except OSError:
                    pass
            try:
                self._socket.close()
            except OSError:
                pass
            self._socket = None

        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

    def _open_socket(self) -> socket.socket:
        if os.name == "nt":
            bind_address = self.bound_interface or _resolve_local_ip()
            raw_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            raw_socket.bind((bind_address, 0))
            raw_socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            raw_socket.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
            raw_socket.settimeout(1.0)
            self.bound_interface = bind_address
            return raw_socket

        raw_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
        if self.bound_interface:
            raw_socket.bind((self.bound_interface, 0))
        raw_socket.settimeout(1.0)
        return raw_socket

    def _capture_loop(self) -> None:
        if self._socket is None:
            return

        while not self._stop_event.is_set():
            try:
                raw_packet, _ = self._socket.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as error:
                if not self._stop_event.is_set() and self.error_handler:
                    self.error_handler(error)
                break

            packet_time = time.time()
            if (
                self.packet_interval_seconds > 0
                and packet_time - self._last_sampled_at < self.packet_interval_seconds
            ):
                continue

            parsed_packet = parse_raw_packet(raw_packet, timestamp=packet_time)
            if parsed_packet is None:
                continue

            self._last_sampled_at = packet_time
            self.packet_handler(parsed_packet)


def parse_raw_packet(packet_data: bytes, *, timestamp: float) -> ParsedPacket | None:
    ip_packet = _strip_link_layer(packet_data)
    if ip_packet is None or len(ip_packet) < 20:
        return None

    version_ihl = ip_packet[0]
    version = version_ihl >> 4
    if version != 4:
        return None

    internet_header_length = (version_ihl & 0x0F) * 4
    if internet_header_length < 20 or len(ip_packet) < internet_header_length:
        return None

    total_length = struct.unpack("!H", ip_packet[2:4])[0] or len(ip_packet)
    packet_length = min(total_length, len(ip_packet))
    protocol_number = int(ip_packet[9])
    src_ip = socket.inet_ntoa(ip_packet[12:16])
    dst_ip = socket.inet_ntoa(ip_packet[16:20])
    payload = ip_packet[internet_header_length:packet_length]

    if protocol_number == socket.IPPROTO_TCP:
        transport = _parse_tcp_segment(payload)
        if transport is None:
            return None
        protocol_name = "tcp"
    elif protocol_number == socket.IPPROTO_UDP:
        transport = _parse_udp_datagram(payload)
        if transport is None:
            return None
        protocol_name = "udp"
    elif protocol_number == socket.IPPROTO_ICMP:
        transport = {
            "src_port": 0,
            "dst_port": 0,
            "tcp_flags": "",
            "tcp_window_size": 0,
            "transport_header_length": 8,
            "payload_length": max(len(payload) - 8, 0),
            "application_payload": payload[8:],
        }
        protocol_name = "icmp"
    else:
        return None

    raw_application_payload = transport.get("application_payload", b"")
    application_payload = (
        bytes(raw_application_payload)
        if isinstance(raw_application_payload, (bytes, bytearray))
        else b""
    )

    return ParsedPacket(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        protocol_name=protocol_name,
        protocol_number=protocol_name_to_number(protocol_name),
        src_port=int(transport["src_port"]),
        dst_port=int(transport["dst_port"]),
        packet_length=max(packet_length, 0),
        payload_length=max(int(transport["payload_length"]), 0),
        transport_header_length=max(int(transport["transport_header_length"]), 0),
        tcp_flags=str(transport.get("tcp_flags", "")),
        tcp_window_size=max(int(transport.get("tcp_window_size", 0)), 0),
        application_payload=application_payload,
    )


def _strip_link_layer(packet_data: bytes) -> bytes | None:
    if not packet_data:
        return None

    if packet_data[0] >> 4 == 4:
        return packet_data

    if len(packet_data) < 14:
        return None

    ethernet_type = struct.unpack("!H", packet_data[12:14])[0]
    if ethernet_type != 0x0800:
        return None

    return packet_data[14:]


def _parse_tcp_segment(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 20:
        return None

    src_port, dst_port = struct.unpack("!HH", payload[:4])
    data_offset = (payload[12] >> 4) * 4
    header_length = max(data_offset, 20)
    if len(payload) < header_length:
        return None

    flags = payload[13]
    window_size = struct.unpack("!H", payload[14:16])[0]

    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_flags": _format_tcp_flags(flags),
        "tcp_window_size": window_size,
        "transport_header_length": header_length,
        "payload_length": max(len(payload) - header_length, 0),
        "application_payload": payload[header_length:],
    }


def _parse_udp_datagram(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 8:
        return None

    src_port, dst_port = struct.unpack("!HH", payload[:4])
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_window_size": 0,
        "transport_header_length": 8,
        "payload_length": max(len(payload) - 8, 0),
        "application_payload": payload[8:],
    }


def _format_tcp_flags(flags: int) -> str:
    formatted_flags: list[str] = []
    if flags & 0x20:
        formatted_flags.append("U")
    if flags & 0x10:
        formatted_flags.append("A")
    if flags & 0x08:
        formatted_flags.append("P")
    if flags & 0x04:
        formatted_flags.append("R")
    if flags & 0x02:
        formatted_flags.append("S")
    if flags & 0x01:
        formatted_flags.append("F")
    return "".join(formatted_flags)


def _resolve_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe_socket:
            probe_socket.connect(("8.8.8.8", 80))
            return probe_socket.getsockname()[0]
    except OSError:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        return hostname_ip or "127.0.0.1"
