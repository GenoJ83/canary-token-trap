"""Comprehensive unit and CLI E2E tests for canary-token-trap."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from src.core.registry import CanaryRegistry, CanaryToken
from src.engine.correlator import CanaryLogScanner, render_decoy_dotenv


def test_registry_mint_verify_and_tamper_detection(tmp_path):
    reg = CanaryRegistry(signing_salt="unit-test-salt")
    t1 = reg.mint("api-1", "API_KEY", "/srv/.env", "seed-1")
    t2 = reg.mint("db-1", "DB_URI", "/srv/db.conf", "seed-2")
    assert t1.value.startswith("CANARY_API_")
    assert t2.value.startswith("postgresql://canary_ro:CANARY_DB_")
    assert reg.verify_integrity(t1)
    tampered = CanaryToken(t1.token_id, t1.token_type, "MODIFIED", t1.placement, t1.created_at, t1.integrity_hmac)
    assert not reg.verify_integrity(tampered)

    reg_path = reg.save(tmp_path / "reg.json")
    loaded = CanaryRegistry.load(reg_path, signing_salt="unit-test-salt")
    assert len(loaded.tokens) == 2
    assert "TRAP_API_1=" in render_decoy_dotenv(loaded.tokens)

    with pytest.raises(ValueError):
        reg.mint("bad", "INVALID_TYPE", "/tmp", "seed")


def test_scanner_and_cli_roundtrip(tmp_path):
    reg_file = tmp_path / "r.json"
    bait_file = tmp_path / "decoy.env"
    log_file = tmp_path / "siem.log"

    p_gen = subprocess.run(
        [sys.executable, "-m", "src.cli", "generate", "--id", "k1", "--type", "ENV_SECRET", "--placement", "backup/.env", "--registry", str(reg_file), "--json"],
        capture_output=True, text=True, check=True,
    )
    val = json.loads(p_gen.stdout)["value"]

    subprocess.run(
        [sys.executable, "-m", "src.cli", "deploy-bait", "--registry", str(reg_file), "--output", str(bait_file)],
        capture_output=True, text=True, check=True,
    )
    assert val in bait_file.read_text(encoding="utf-8")

    # Clean log -> exit 0
    log_file.write_text("2026-12-20T00:00:00Z normal traffic\n", encoding="utf-8")
    p_ok = subprocess.run(
        [sys.executable, "-m", "src.cli", "scan-logs", "--registry", str(reg_file), "--log", str(log_file)],
        capture_output=True, text=True, check=True,
    )
    assert "CLEAR" in p_ok.stdout

    # Triggered log -> exit 1
    log_file.write_text(f"2026-12-20T00:05:00Z suspicious request header={val}\n", encoding="utf-8")
    p_hit = subprocess.run(
        [sys.executable, "-m", "src.cli", "scan-logs", "--registry", str(reg_file), "--log", str(log_file), "--json"],
        capture_output=True, text=True,
    )
    assert p_hit.returncode == 1
    assert json.loads(p_hit.stdout)["alert_count"] == 1
    assert len(CanaryLogScanner.scan_file(log_file, CanaryRegistry.load(reg_file).tokens)) == 1


def test_canary_cli_inprocess_coverage(tmp_path):
    from src.cli import main as cli_main

    reg_file = tmp_path / "inproc.json"
    bait_file = tmp_path / "inproc.env"
    log_file = tmp_path / "inproc.log"
    assert cli_main(["generate", "--id", "c1", "--type", "WEB_URL", "--placement", "wiki", "--registry", str(reg_file)]) == 0
    assert cli_main(["generate", "--id", "c2", "--type", "API_KEY", "--placement", "env", "--registry", str(reg_file), "--json"]) == 0
    assert cli_main(["deploy-bait", "--registry", str(reg_file), "--output", str(bait_file)]) == 0
    log_file.write_text("clean line\n", encoding="utf-8")
    assert cli_main(["scan-logs", "--registry", str(reg_file), "--log", str(log_file)]) == 0
    assert cli_main(["scan-logs", "--registry", "examples/canary_registry.json", "--log", "examples/sample_access.log"]) == 1
    assert cli_main(["scan-logs", "--registry", "examples/canary_registry.json", "--log", "examples/sample_access.log", "--json"]) == 1
