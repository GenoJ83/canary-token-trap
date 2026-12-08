"""Domain-specific incident response playbook lookup and Markdown brief renderer for canary-token-trap."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PlaybookStep:
    technique_id: str
    title: str
    action: str


PLAYBOOKS: dict[str, PlaybookStep] = {
    'T1552': PlaybookStep('T1552', 'Immediate Intrusion Triage on Canary Hit', 'Treat any canary token trigger as P1 incident: isolate host where token was planted and rotate adjacent real secrets.'),
    'T1078': PlaybookStep('T1078', 'Audit Credential Replay Source', 'Trace source IP, user-agent, and IAM/API audit trail for all calls around the tripwire timestamp.'),
}


def lookup_playbook(technique_id: str) -> PlaybookStep:
    tid = technique_id.upper()
    if tid in PLAYBOOKS:
        return PLAYBOOKS[tid]
    return PlaybookStep(tid, "Standard SOC Triage", "Verify source context, collect logs, and escalate to incident response team.")


def render_markdown_brief(title: str, techniques: list[str]) -> str:
    lines = [f"# Incident Response Brief: {title}", "", "## Recommended Containment & Remediation", ""]
    for tid in sorted(set(techniques)):
        step = lookup_playbook(tid)
        lines.append(f"- **{step.technique_id} — {step.title}**: {step.action}")
    return "\n".join(lines) + "\n"
