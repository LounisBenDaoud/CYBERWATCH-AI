from __future__ import annotations

import pytest

from backend.utils.attack_map import (
    MODEL_CATEGORY_TECHNIQUES,
    RULE_TECHNIQUES,
    attack_payload,
    technique_for_category,
    technique_for_rule,
)


EXPECTED_RULES = {
    "vertical-port-scan",
    "repeated-auth-connections",
    "syn-rate-spike",
    "packet-rate-spike",
    "suspicious-http-probes",
    "nikto-user-agent",
    "http-probe-sweep",
    "known-exploit-probe",
    "repeated-c2-beacon",
    "unusual-port-beacon",
}

EXPECTED_CATEGORIES = {
    "Benign",
    "Normal",
    "DoS/DDoS",
    "PortScan",
    "BruteForce",
    "WebAttack",
    "Botnet",
    "Exploit",
}


def test_every_behavior_rule_has_a_mapping() -> None:
    assert set(RULE_TECHNIQUES) == EXPECTED_RULES


def test_every_model_category_has_a_mapping() -> None:
    assert set(MODEL_CATEGORY_TECHNIQUES) == EXPECTED_CATEGORIES


@pytest.mark.parametrize(
    ("rule_id", "technique_id"),
    [
        ("vertical-port-scan", "T1046"),
        ("repeated-auth-connections", "T1110"),
        ("syn-rate-spike", "T1498"),
        ("packet-rate-spike", "T1498"),
        ("suspicious-http-probes", "T1190"),
        ("nikto-user-agent", "T1595.002"),
        ("http-probe-sweep", "T1595.003"),
        ("known-exploit-probe", "T1190"),
        ("repeated-c2-beacon", "T1071"),
        ("unusual-port-beacon", "T1071"),
    ],
)
def test_rule_technique_ids(rule_id: str, technique_id: str) -> None:
    technique = technique_for_rule(rule_id)
    assert technique.technique_id == technique_id
    assert technique.technique_name
    assert technique.tactic


def test_unknown_rule_and_category_fall_back_to_empty() -> None:
    technique = technique_for_rule("not-a-real-rule")
    assert technique.technique_id == ""
    assert technique_for_category("Mystery").technique_id == ""


def test_benign_traffic_maps_to_no_technique() -> None:
    assert technique_for_category("Benign").technique_id == ""
    payload = attack_payload("Benign", None)
    assert payload == {
        "attack_technique_id": None,
        "attack_technique_name": None,
        "attack_tactic": None,
    }


def test_category_technique_ids() -> None:
    expected = {
        "DoS/DDoS": "T1498",
        "PortScan": "T1046",
        "BruteForce": "T1110",
        "WebAttack": "T1190",
        "Botnet": "T1071",
        "Exploit": "T1203",
    }
    for category, technique_id in expected.items():
        assert technique_for_category(category).technique_id == technique_id
        assert technique_for_category(category).tactic


def test_rule_mapping_takes_precedence_over_category() -> None:
    # Nikto is a WebAttack-classified rule but maps to vulnerability scanning.
    payload = attack_payload("WebAttack", "nikto-user-agent")
    assert payload["attack_technique_id"] == "T1595.002"


def test_attack_payload_shape() -> None:
    payload = attack_payload("BruteForce", "repeated-auth-connections")
    assert payload == {
        "attack_technique_id": "T1110",
        "attack_technique_name": "Brute Force",
        "attack_tactic": "Credential Access",
    }
