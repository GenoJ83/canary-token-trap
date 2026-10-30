"""Unit tests for MITRE ATT&CK Navigator layer generator."""
from __future__ import annotations

from src.threat_intel.attack_navigator import build_attack_layer


def test_builds_valid_attack_navigator_v45_layer() -> None:
    layer = build_attack_layer(['T1552', 'T1078'] + ['T1552', 'T1552'])
    assert layer["versions"]["layer"] == "4.5"
    assert layer["domain"] == "enterprise-attack"
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert by_id['T1552']["score"] == 3
    assert by_id['T1552']["color"] == "#dc2626"
