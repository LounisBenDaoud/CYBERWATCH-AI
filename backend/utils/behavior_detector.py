from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
import re
from statistics import fmean, pstdev
from typing import Protocol, TypeVar
from urllib.parse import unquote

from backend.config import env_flag


AUTHENTICATION_PORTS = {21, 22, 23, 3389}
PORT_SCAN_WINDOW_SECONDS = 10.0
PORT_SCAN_MIN_ATTEMPTS = 12
PORT_SCAN_MIN_PORTS = 12
BRUTE_FORCE_WINDOW_SECONDS = 30.0
BRUTE_FORCE_MIN_ATTEMPTS = 8
# Preserve the existing targeted rule; common HTTPS/development ports are not
# automatically evidence of C2. Broader periodicity detection is opt-in.
BOTNET_C2_PORTS = {4444, 6667, 6697}
# Well-known/service ports excluded from the generic beacon heuristic: periodic
# connections to these are routine (DNS retries, keep-alives, web traffic), so
# beaconing detection there would be noise. Anything not listed and not a
# known C2 port counts as an unusual beacon destination.
COMMON_SERVICE_PORTS = frozenset(
    {20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 110, 123, 137, 138, 139, 143,
     161, 389, 443, 445, 465, 587, 636, 993, 995, 1433, 3306, 3389, 5432,
     5900, 6379, 8080, 8443, 9200}
)
BOTNET_BEACON_WINDOW_SECONDS = 30.0
BOTNET_BEACON_MIN_ATTEMPTS = 6
BOTNET_BEACON_MIN_SPAN_SECONDS = 4.0
# Generic (unusual-port) beaconing demands a steadier pattern before alerting.
BOTNET_GENERIC_BEACON_MIN_ATTEMPTS = 8
BOTNET_GENERIC_BEACON_MIN_SPAN_SECONDS = 10.0
HTTP_SWEEP_WINDOW_SECONDS = 10.0
HTTP_SWEEP_MIN_REQUESTS = 30
HTTP_SWEEP_MIN_PATHS = 15
HTTP_SIGNATURE_WINDOW_SECONDS = 30.0
HTTP_SIGNATURE_MIN_HITS = 2
DOS_WINDOW_SECONDS = 3.0
DOS_SYN_THRESHOLD = 250
DOS_PACKET_THRESHOLD = 600
STATE_RETENTION_SECONDS = 120.0

HTTP_REQUEST_PATTERN = re.compile(
    rb"(?:^|\r?\n)(GET|POST|HEAD|OPTIONS|PUT|DELETE|TRACE|CONNECT|PATCH)\s+([^\s]{1,2048})\s+HTTP/\d(?:\.\d)?",
    re.IGNORECASE,
)
NIKTO_USER_AGENT_PATTERN = re.compile(
    rb"(?:^|\r?\n)User-Agent\s*:\s*[^\r\n]*Nikto",
    re.IGNORECASE,
)
# High-confidence exploit-probe markers are intentionally narrow. They identify
# recognizable delivery syntax rather than broad words such as "exploit" or
# "jndi", which would create noisy alerts in ordinary HTTP traffic.
EXPLOIT_PAYLOAD_SIGNATURES = (
    (
        "shellshock-function-prefix",
        re.compile(rb"\(\s*\)\s*\{\s*:;\s*\};", re.IGNORECASE),
    ),
    (
        "log4shell-jndi-lookup",
        re.compile(
            rb"\$\{\s*jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|http|https)\s*:",
            re.IGNORECASE,
        ),
    ),
)
SUSPICIOUS_HTTP_TOKENS = (
    "/.env",
    "/.git",
    "/cgi-bin",
    "/wp-config.php",
    "/phpmyadmin",
    "/server-status",
    "../",
    "%2e%2e",
    "%252e",
    "<script",
    "union select",
    "or 1=1",
    "/etc/passwd",
    "boot.ini",
)


@dataclass(frozen=True, slots=True)
class LiveDetection:
    classification: str
    rule_id: str
    evidence_score: float
    evidence: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class _HttpRequest:
    timestamp: float
    path: str
    signature_hit: bool


class PacketObservation(Protocol):
    timestamp: float
    src_ip: str
    dst_ip: str
    protocol_name: str
    src_port: int
    dst_port: int
    packet_length: int
    tcp_flags: str
    application_payload: bytes


KeyType = TypeVar("KeyType")


class LiveBehaviorDetector:
    """Correlates bounded live packet metadata into source-level IDS alerts."""

    def __init__(
        self,
        *,
        enable_generic_beacon: bool | None = None,
        beacon_exclusions: frozenset[tuple[str, int]] | set[tuple[str, int]] = frozenset(),
    ) -> None:
        # Periodicity alone cannot distinguish malware from legitimate polling.
        # Keep the expanded heuristic off until calibrated for the deployment.
        self.enable_generic_beacon = (
            env_flag("CYBERWATCH_GENERIC_BEACON_ENABLED")
            if enable_generic_beacon is None else enable_generic_beacon
        )
        self.beacon_exclusions = frozenset(beacon_exclusions)
        self._scan_attempts: dict[tuple[str, str], deque[tuple[float, int]]] = defaultdict(
            lambda: deque(maxlen=4096)
        )
        self._service_syns: dict[tuple[str, str, int], deque[float]] = defaultdict(
            lambda: deque(maxlen=4096)
        )
        self._auth_attempts: dict[tuple[str, str, int], deque[float]] = defaultdict(
            lambda: deque(maxlen=1024)
        )
        self._c2_attempts: dict[
            tuple[str, str, int], deque[tuple[float, int]]
        ] = defaultdict(lambda: deque(maxlen=1024))
        self._packet_activity: dict[tuple[str, str], deque[float]] = defaultdict(
            lambda: deque(maxlen=8192)
        )
        self._http_requests: dict[
            tuple[str, str, int], deque[_HttpRequest]
        ] = defaultdict(lambda: deque(maxlen=4096))
        self._cooldowns: dict[tuple[str, str, str, int], float] = {}
        self._last_global_prune: float = 0.0

    def observe_packet(self, packet: PacketObservation) -> LiveDetection | None:
        now = float(packet.timestamp)
        src_ip = str(packet.src_ip)
        dst_ip = str(packet.dst_ip)
        dst_port = int(packet.dst_port)
        protocol_name = str(packet.protocol_name).lower()
        tcp_flags = str(packet.tcp_flags)

        if now - self._last_global_prune >= 5.0:
            self._prune_all(now)
            self._last_global_prune = now

        activity_key = (src_ip, dst_ip)
        activity = self._packet_activity[activity_key]
        activity.append(now)
        self._prune_timestamps(activity, now - DOS_WINDOW_SECONDS)

        if protocol_name == "tcp":
            exploit_signature = self._match_exploit_signature(packet.application_payload)
            if exploit_signature is not None:
                # A cooldown suppresses this rule's alert but must not swallow the
                # lower-priority checks below (web attacks, SYN checks).
                exploit_detection = self._emit(
                    now=now,
                    classification="Exploit",
                    rule_id="known-exploit-probe",
                    evidence_score=99.0,
                    evidence={
                        "signature": exploit_signature,
                        "destination_port": dst_port,
                    },
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    cooldown_seconds=30.0,
                )
                if exploit_detection is not None:
                    return exploit_detection

            http_rule = self._observe_http(packet, now, src_ip, dst_ip, dst_port)
            if http_rule is not None:
                rule_id, score, evidence = http_rule
                http_detection = self._emit(
                    now=now,
                    classification="WebAttack",
                    rule_id=rule_id,
                    evidence_score=score,
                    evidence=evidence,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    cooldown_seconds=20.0,
                )
                if http_detection is not None:
                    return http_detection

        is_initial_syn = protocol_name == "tcp" and "S" in tcp_flags and "A" not in tcp_flags
        if is_initial_syn:
            scan_key = (src_ip, dst_ip)
            scan_attempts = self._scan_attempts[scan_key]
            scan_attempts.append((now, dst_port))
            self._prune_pairs(scan_attempts, now - PORT_SCAN_WINDOW_SECONDS)
            unique_ports = {port for _, port in scan_attempts}

            service_key = (src_ip, dst_ip, dst_port)
            service_syns = self._service_syns[service_key]
            service_syns.append(now)
            self._prune_timestamps(service_syns, now - DOS_WINDOW_SECONDS)

            if (
                len(scan_attempts) >= PORT_SCAN_MIN_ATTEMPTS
                and len(unique_ports) >= PORT_SCAN_MIN_PORTS
            ):
                # A cooldown suppresses this rule's alert but must not swallow the
                # lower-priority checks below (brute force and botnet).
                scan_detection = self._emit(
                    now=now,
                    classification="PortScan",
                    rule_id="vertical-port-scan",
                    evidence_score=96.0,
                    evidence={
                        "attempts_10s": len(scan_attempts),
                        "unique_ports_10s": len(unique_ports),
                    },
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=0,
                    cooldown_seconds=15.0,
                )
                if scan_detection is not None:
                    return scan_detection

            if dst_port in AUTHENTICATION_PORTS:
                auth_attempts = self._auth_attempts[service_key]
                auth_attempts.append(now)
                self._prune_timestamps(
                    auth_attempts,
                    now - BRUTE_FORCE_WINDOW_SECONDS,
                )
                if len(auth_attempts) >= BRUTE_FORCE_MIN_ATTEMPTS:
                    brute_detection = self._emit(
                        now=now,
                        classification="BruteForce",
                        rule_id="repeated-auth-connections",
                        evidence_score=91.0,
                        evidence={
                            "attempts_30s": len(auth_attempts),
                            "destination_port": dst_port,
                        },
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        cooldown_seconds=20.0,
                    )
                    if brute_detection is not None:
                        return brute_detection

            beacon_watched = (dst_ip, dst_port) not in self.beacon_exclusions and (
                dst_port in BOTNET_C2_PORTS or (
                    self.enable_generic_beacon and dst_port not in COMMON_SERVICE_PORTS
                )
            )
            if beacon_watched:
                c2_attempts = self._c2_attempts[service_key]
                self._prune_pairs(
                    c2_attempts,
                    now - BOTNET_BEACON_WINDOW_SECONDS,
                )

                # TCP retransmissions keep the same source port. Count each
                # connection attempt once so packet loss cannot manufacture a
                # beaconing alert.
                if not any(source_port == packet.src_port for _, source_port in c2_attempts):
                    c2_attempts.append((now, int(packet.src_port)))

                observed_span = (
                    c2_attempts[-1][0] - c2_attempts[0][0]
                    if len(c2_attempts) > 1
                    else 0.0
                )
                is_known_c2 = dst_port in BOTNET_C2_PORTS
                min_attempts = (
                    BOTNET_BEACON_MIN_ATTEMPTS
                    if is_known_c2
                    else BOTNET_GENERIC_BEACON_MIN_ATTEMPTS
                )
                min_span = (
                    BOTNET_BEACON_MIN_SPAN_SECONDS
                    if is_known_c2
                    else BOTNET_GENERIC_BEACON_MIN_SPAN_SECONDS
                )
                interval_cv = None
                periodic = is_known_c2
                if not is_known_c2 and len(c2_attempts) >= min_attempts:
                    # Evaluate only the latest qualifying sequence. A burst plus
                    # one delayed retry is not a periodic connection pattern.
                    recent = list(c2_attempts)[-min_attempts:]
                    intervals = [b[0] - a[0] for a, b in zip(recent, recent[1:])]
                    mean_interval = fmean(intervals)
                    if mean_interval > 0:
                        interval_cv = pstdev(intervals) / mean_interval
                        periodic = (
                            min(intervals) > 0
                            and recent[-1][0] - recent[0][0] >= min_span
                            and interval_cv <= 0.2
                        )
                if (
                    len(c2_attempts) >= min_attempts
                    and observed_span >= min_span
                    and periodic
                ):
                    rule_id = (
                        "repeated-c2-beacon"
                        if is_known_c2
                        else "unusual-port-beacon"
                    )
                    botnet_detection = self._emit(
                        now=now,
                        classification="Botnet",
                        rule_id=rule_id,
                        evidence_score=93.0 if is_known_c2 else 70.0,
                        evidence={
                            "attempts_30s": len(c2_attempts),
                            "distinct_source_ports": len(c2_attempts),
                            "destination_port": dst_port,
                            "observed_span_seconds": round(observed_span, 1),
                            "interval_cv": round(interval_cv, 3) if interval_cv is not None else None,
                            "heuristic_only": True,
                        },
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        dst_port=dst_port,
                        cooldown_seconds=30.0,
                    )
                    if botnet_detection is not None:
                        return botnet_detection

            if len(service_syns) >= DOS_SYN_THRESHOLD:
                syn_detection = self._emit(
                    now=now,
                    classification="DoS/DDoS",
                    rule_id="syn-rate-spike",
                    evidence_score=97.0,
                    evidence={
                        "syns_3s": len(service_syns),
                        "destination_port": dst_port,
                    },
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    cooldown_seconds=15.0,
                )
                if syn_detection is not None:
                    return syn_detection

        if len(activity) >= DOS_PACKET_THRESHOLD:
            packet_detection = self._emit(
                now=now,
                classification="DoS/DDoS",
                rule_id="packet-rate-spike",
                evidence_score=94.0,
                evidence={"packets_3s": len(activity)},
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=0,
                cooldown_seconds=15.0,
            )
            if packet_detection is not None:
                return packet_detection

        return None

    def _observe_http(
        self,
        packet: PacketObservation,
        now: float,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
    ) -> tuple[str, float, dict[str, object]] | None:
        payload = packet.application_payload[:16_384]
        if not payload:
            return None

        matches = list(HTTP_REQUEST_PATTERN.finditer(payload))
        nikto_user_agent = NIKTO_USER_AGENT_PATTERN.search(payload) is not None
        if not matches and not nikto_user_agent:
            return None

        key = (src_ip, dst_ip, dst_port)
        requests = self._http_requests[key]

        for match in matches:
            path = self._normalize_path(match.group(2))
            requests.append(
                _HttpRequest(
                    timestamp=now,
                    path=path,
                    signature_hit=self._has_suspicious_token(path),
                )
            )

        self._prune_http_requests(requests, now - HTTP_SIGNATURE_WINDOW_SECONDS)

        if nikto_user_agent:
            return (
                "nikto-user-agent",
                99.0,
                {
                    "user_agent": "Nikto",
                    "destination_port": dst_port,
                },
            )

        signature_hits = sum(request.signature_hit for request in requests)
        if signature_hits >= HTTP_SIGNATURE_MIN_HITS:
            return (
                "suspicious-http-probes",
                97.0,
                {
                    "signature_hits_30s": signature_hits,
                    "destination_port": dst_port,
                },
            )

        recent_requests = [
            request
            for request in requests
            if request.timestamp >= now - HTTP_SWEEP_WINDOW_SECONDS
        ]
        unique_paths = {request.path for request in recent_requests}
        if (
            len(recent_requests) >= HTTP_SWEEP_MIN_REQUESTS
            and len(unique_paths) >= HTTP_SWEEP_MIN_PATHS
        ):
            return (
                "http-probe-sweep",
                95.0,
                {
                    "requests_10s": len(recent_requests),
                    "unique_paths_10s": len(unique_paths),
                    "destination_port": dst_port,
                },
            )

        return None

    def _emit(
        self,
        *,
        now: float,
        classification: str,
        rule_id: str,
        evidence_score: float,
        evidence: dict[str, object],
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        cooldown_seconds: float,
    ) -> LiveDetection | None:
        cooldown_key = (rule_id, src_ip, dst_ip, dst_port)
        last_alert_at = self._cooldowns.get(cooldown_key)
        if last_alert_at is not None and now - last_alert_at < cooldown_seconds:
            return None

        self._cooldowns[cooldown_key] = now
        return LiveDetection(
            classification=classification,
            rule_id=rule_id,
            evidence_score=evidence_score,
            evidence=evidence,
        )

    def _prune_all(self, now: float) -> None:
        self._prune_mapping_pairs(
            self._scan_attempts,
            now - PORT_SCAN_WINDOW_SECONDS,
        )
        self._prune_mapping_timestamps(
            self._service_syns,
            now - DOS_WINDOW_SECONDS,
        )
        self._prune_mapping_timestamps(
            self._auth_attempts,
            now - BRUTE_FORCE_WINDOW_SECONDS,
        )
        self._prune_mapping_pairs(
            self._c2_attempts,
            now - BOTNET_BEACON_WINDOW_SECONDS,
        )
        self._prune_mapping_timestamps(
            self._packet_activity,
            now - DOS_WINDOW_SECONDS,
        )

        http_cutoff = now - HTTP_SIGNATURE_WINDOW_SECONDS
        for key in list(self._http_requests):
            requests = self._http_requests[key]
            self._prune_http_requests(requests, http_cutoff)
            if not requests:
                _ = self._http_requests.pop(key, None)

        cooldown_cutoff = now - STATE_RETENTION_SECONDS
        self._cooldowns = {
            key: timestamp
            for key, timestamp in self._cooldowns.items()
            if timestamp >= cooldown_cutoff
        }

    @staticmethod
    def _normalize_path(raw_path: bytes) -> str:
        text = raw_path.decode("latin-1", errors="ignore").strip().lower()
        for _ in range(2):
            try:
                text = unquote(text)
            except Exception:
                break
        return text[:512]

    @staticmethod
    def _has_suspicious_token(path: str) -> bool:
        return any(token in path for token in SUSPICIOUS_HTTP_TOKENS)

    @staticmethod
    def _match_exploit_signature(payload: bytes) -> str | None:
        bounded_payload = payload[:16_384]
        if not bounded_payload:
            return None
        for signature_name, signature_pattern in EXPLOIT_PAYLOAD_SIGNATURES:
            if signature_pattern.search(bounded_payload) is not None:
                return signature_name
        return None

    @staticmethod
    def _prune_timestamps(values: deque[float], cutoff: float) -> None:
        while values and values[0] < cutoff:
            _ = values.popleft()

    @staticmethod
    def _prune_pairs(values: deque[tuple[float, int]], cutoff: float) -> None:
        while values and values[0][0] < cutoff:
            _ = values.popleft()

    @staticmethod
    def _prune_http_requests(values: deque[_HttpRequest], cutoff: float) -> None:
        while values and values[0].timestamp < cutoff:
            _ = values.popleft()

    @classmethod
    def _prune_mapping_timestamps(
        cls,
        mapping: dict[KeyType, deque[float]],
        cutoff: float,
    ) -> None:
        for key in list(mapping):
            cls._prune_timestamps(mapping[key], cutoff)
            if not mapping[key]:
                _ = mapping.pop(key, None)

    @classmethod
    def _prune_mapping_pairs(
        cls,
        mapping: dict[KeyType, deque[tuple[float, int]]],
        cutoff: float,
    ) -> None:
        for key in list(mapping):
            cls._prune_pairs(mapping[key], cutoff)
            if not mapping[key]:
                _ = mapping.pop(key, None)
