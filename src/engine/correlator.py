"""Decoy bait file renderer and SIEM log tripwire correlator."""
from __future__ import annotations

import pathlib
from dataclasses import asdict, dataclass
from typing import Any

from src.core.registry import CanaryToken


@dataclass(frozen=True)
class TripwireAlert:
    token_id: str
    token_type: str
    placement: str
    log_file: str
    line_number: int
    severity: str
    mitre_technique: str
    excerpt: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def render_decoy_dotenv(tokens: list[CanaryToken]) -> str:
    """Renders a decoy .env file embedding registered synthetic canary tripwires."""
    lines = ["# Synthetic deception configuration — monitored by canary-token-trap"]
    for tok in tokens:
        env_key = f"TRAP_{tok.token_id.upper().replace('-', '_')}"
        lines.append(f"{env_key}={tok.value}")
    return "\n".join(lines) + "\n"


class CanaryLogScanner:
    """Correlates access/SIEM log lines against registered canary tokens for instant intrusion alerting."""

    @staticmethod
    def scan_text(log_text: str, tokens: list[CanaryToken], source_name: str = "<stdin>") -> list[TripwireAlert]:
        alerts: list[TripwireAlert] = []
        for idx, line in enumerate(log_text.splitlines(), start=1):
            for tok in tokens:
                if tok.value in line:
                    alerts.append(TripwireAlert(
                        token_id=tok.token_id,
                        token_type=tok.token_type,
                        placement=tok.placement,
                        log_file=source_name,
                        line_number=idx,
                        severity="CRITICAL",
                        mitre_technique="T1552",
                        excerpt=line.strip()[:140],
                    ))
        return alerts

    @classmethod
    def scan_file(cls, log_path: str | pathlib.Path, tokens: list[CanaryToken]) -> list[TripwireAlert]:
        p = pathlib.Path(log_path)
        return cls.scan_text(p.read_text(encoding="utf-8", errors="replace"), tokens, source_name=p.name)
