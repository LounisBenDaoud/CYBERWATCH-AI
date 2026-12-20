from __future__ import annotations

from dataclasses import dataclass


# Static MITRE ATT&CK mapping for CyberWatch AI detections. Lookup only —
# no external calls, no version fetches. Technique ids follow ATT&CK Enterprise
# v15-style naming.


@dataclass(frozen=True, slots=True)
class AttackTechnique:
    technique_id: str
    technique_name: str
    tactic: str


# Static per-rule / per-category severity. This is analyst-assigned metadata
# about the *detection rule*, deliberately independent of the model's per-packet
# confidence score: confidence measures how sure the model is, severity measures
# how much the behavior matters when it fires.
SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_NONE = ""

RULE_SEVERITY: dict[str, str] = {
    "known-exploit-probe": SEVERITY_HIGH,
    "repeated-auth-connections": SEVERITY_HIGH,
    "syn-rate-spike": SEVERITY_HIGH,
    "packet-rate-spike": SEVERITY_HIGH,
    "repeated-c2-beacon": SEVERITY_HIGH,
    "unusual-port-beacon": SEVERITY_HIGH,
    "suspicious-http-probes": SEVERITY_MEDIUM,
    "vertical-port-scan": SEVERITY_MEDIUM,
    "nikto-user-agent": SEVERITY_MEDIUM,
    "http-probe-sweep": SEVERITY_MEDIUM,
}

MODEL_CATEGORY_SEVERITY: dict[str, str] = {
    "Benign": SEVERITY_NONE,
    "Normal": SEVERITY_NONE,
    "DoS/DDoS": SEVERITY_HIGH,
    "Exploit": SEVERITY_HIGH,
    "Botnet": SEVERITY_HIGH,
    "BruteForce": SEVERITY_HIGH,
    "WebAttack": SEVERITY_MEDIUM,
    "PortScan": SEVERITY_MEDIUM,
}


# Behavior rules emitted by LiveBehaviorDetector (backend/utils/behavior_detector.py).
RULE_TECHNIQUES: dict[str, AttackTechnique] = {
    "vertical-port-scan": AttackTechnique(
        "T1046", "Network Service Discovery", "Discovery"
    ),
    "repeated-auth-connections": AttackTechnique(
        "T1110", "Brute Force", "Credential Access"
    ),
    "syn-rate-spike": AttackTechnique(
        "T1498", "Network Denial of Service", "Impact"
    ),
    "packet-rate-spike": AttackTechnique(
        "T1498", "Network Denial of Service", "Impact"
    ),
    "suspicious-http-probes": AttackTechnique(
        "T1190", "Exploit Public-Facing Application", "Initial Access"
    ),
    "nikto-user-agent": AttackTechnique(
        "T1595.002", "Active Scanning: Vulnerability Scanning", "Reconnaissance"
    ),
    "http-probe-sweep": AttackTechnique(
        "T1595.003", "Active Scanning: Wordlist Scanning", "Reconnaissance"
    ),
    "known-exploit-probe": AttackTechnique(
        "T1190", "Exploit Public-Facing Application", "Initial Access"
    ),
    "repeated-c2-beacon": AttackTechnique(
        "T1071", "Application Layer Protocol", "Command and Control"
    ),
    "unusual-port-beacon": AttackTechnique(
        "T1071", "Application Layer Protocol", "Command and Control"
    ),
}

# Model classifications (CICIDS-style labels; "Benign" = benign traffic).
MODEL_CATEGORY_TECHNIQUES: dict[str, AttackTechnique] = {
    "Benign": AttackTechnique("", "", ""),
    "Normal": AttackTechnique("", "", ""),

    "DoS/DDoS": AttackTechnique("T1498", "Network Denial of Service", "Impact"),
    "PortScan": AttackTechnique("T1046", "Network Service Discovery", "Discovery"),
    "BruteForce": AttackTechnique("T1110", "Brute Force", "Credential Access"),
    "WebAttack": AttackTechnique("T1190", "Exploit Public-Facing Application", "Initial Access"),
    "Botnet": AttackTechnique("T1071", "Application Layer Protocol", "Command and Control"),
    "Exploit": AttackTechnique("T1203", "Exploitation for Client Execution", "Execution"),
}

# Sentinel for rules/categories not present in the tables (defensive: keeps
# payloads stable if a new rule or label is added without a mapping).
_UNKNOWN = AttackTechnique("", "None", "")


def technique_for_rule(rule_id: str | None) -> AttackTechnique:
    if rule_id is None:
        return _UNKNOWN
    return RULE_TECHNIQUES.get(rule_id, _UNKNOWN)


def technique_for_category(classification: str) -> AttackTechnique:
    return MODEL_CATEGORY_TECHNIQUES.get(classification, _UNKNOWN)


def attack_payload(classification: str, rule_id: str | None) -> dict[str, str | None]:
    """Flattened ATT&CK fields for event payloads and log rows.

    Behavior rules take precedence over the model-category mapping because a
    rule identifies the observed behavior more precisely than the classifier.
    """
    technique = (
        technique_for_rule(rule_id)
        if rule_id is not None
        else technique_for_category(classification)
    )
    return {
        "attack_technique_id": technique.technique_id or None,
        "attack_technique_name": technique.technique_name or None,
        "attack_tactic": technique.tactic or None,
    }


def severity_for(classification: str, rule_id: str | None) -> str:
    """Severity of a detection: behavior rules take precedence, mirroring
    attack_payload(). Unknown rules/categories and benign traffic get no
    severity, so they are never notification-eligible."""
    severity = (
        RULE_SEVERITY.get(rule_id, "")
        if rule_id is not None
        else MODEL_CATEGORY_SEVERITY.get(classification, "")
    )
    return severity or SEVERITY_NONE
