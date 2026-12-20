# Canary Token Tripwire & Deception Trap

[![CI](https://github.com/GenoJ83/canary-token-trap/actions/workflows/ci.yml/badge.svg)](https://github.com/GenoJ83/canary-token-trap/actions)
[![Release](https://img.shields.io/badge/release-v1.0.0-brightgreen)](https://github.com/GenoJ83/canary-token-trap/releases/tag/v1.0.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%20|%203.11%20|%203.12-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A **zero-dependency defensive honey-token generator, bait deployer, and SIEM log tripwire correlator**. Mint clearly scoped synthetic canary credentials (`API_KEY`, `DB_URI`, `WEB_URL`, `ENV_SECRET`), plant decoy configuration files, and trigger instant `CRITICAL` high-confidence alerts the moment an unauthorized actor touches or replays a bait token.

---

## Architecture & Tripwire Lifecycle

```mermaid
flowchart LR
    Mint["canary-trap generate"] --> Reg["HMAC-Signed CanaryRegistry (JSON)"]
    Reg --> Bait["deploy-bait -> Decoy .env / Runbook"]
    Bait -->|"Touched or Replayed"| Logs["HTTP / API / SIEM Access Logs"]
    Logs & Reg --> Scanner["CanaryLogScanner (Zero False Positives)"]
    Scanner --> Alert["CRITICAL Alert (T1552) + Exit Code 1"]
```

---

## Installation

```bash
git clone https://github.com/GenoJ83/canary-token-trap.git
cd canary-token-trap

pip install -e ".[dev]"
```

---

## CLI Reference & Quickstart

```bash
# 1. Mint a synthetic canary API key into a registry
python -m src.cli generate --id backup-key --type API_KEY --placement /opt/app/.env.backup --registry registry.json

# 2. Deploy decoy .env bait file
python -m src.cli deploy-bait --registry registry.json --output decoy.env

# 3. Scan access logs for triggered canary tokens (exits 1 on any hit)
python -m src.cli scan-logs --registry examples/canary_registry.json --log examples/sample_access.log
```

## Captured Alert Output (`examples/sample_access.log`, exit code `1`)

```text
Canary Tripwire Log Scan (examples/sample_access.log — 2 tokens checked)
  [CRITICAL] prod-env-decoy (API_KEY) triggered at sample_access.log:2 [placement=/opt/app/.env.backup]
  [CRITICAL] wiki-url-trap (WEB_URL) triggered at sample_access.log:3 [placement=docs/internal-runbook.md]
```

## Supported Canary Token Types

| Type | Synthetic Prefix | Typical Placement |
|---|---|---|
| `API_KEY` | `CANARY_API_*` | Decoy `.env.backup`, CI vault bait |
| `DB_URI` | `postgresql://canary_ro:CANARY_DB_*@...` | Decoy database config or wiki page |
| `WEB_URL` | `https://canary.internal.example/t/CANARY_URL_*` | Internal runbooks & incident docs |
| `ENV_SECRET` | `CANARY_ENV_*` | Decoy container environment templates |

## Project Structure

```text
canary-token-trap/
├── .github/workflows/ci.yml        # Python 3.10–3.12 matrix (Ruff, Mypy strict, Pytest >=85%)
├── examples/
│   ├── canary_registry.json        # Sample synthetic canary registry
│   └── sample_access.log           # Sample log triggering 2 tripwires
├── src/
│   ├── cli.py                      # `canary-trap` CLI (`generate`, `deploy-bait`, `scan-logs`)
│   ├── core/registry.py            # HMAC-signed CanaryToken & CanaryRegistry
│   └── engine/correlator.py        # Decoy .env renderer & CanaryLogScanner
├── tests/test_canary_trap.py       # Integrity, bait, scanner & CLI E2E tests
└── pyproject.toml
```

## Testing & CI Quality Gates

```bash
ruff check src/ tests/
mypy src/
PYTHONPATH=. pytest --cov=src --cov-report=term-missing --cov-fail-under=85 tests/
```

## Contributing & Security

- Contribution guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security policy: [SECURITY.md](SECURITY.md)
- License: [MIT License](LICENSE)

---

## Enterprise SIEM, ATT&CK & Policy Governance Modules

In addition to the core CLI, `canary-token-trap` ships composable defensive modules under `src/`:

- **`src/siem/`**: Elastic Common Schema (`ECS 8.11`), RFC 5424 structured syslog (`format_rfc5424`), and sliding-window `AlertDeduplicator` to suppress scan storms.
- **`src/threat_intel/`**: IPv4/IPv6 `CidrAllowlist`, `classify_ip_scope()`, **MITRE ATT&CK Navigator v4.5** layer JSON generator (`build_attack_layer`), and `CompositeRiskScorer` (`P1`–`P4` SLA routing).
- **`src/policy/`**: Time-bounded auditable `WaiverRegistry` and SHA-256 `BaselineDiffGate` for failing CI only on net-new regressions.
- **`src/remediation/`**: Domain incident-response playbooks (`lookup_playbook`, `render_markdown_brief`).
- **`docs/`**: [STRIDE Threat Model](docs/THREAT_MODEL.md), [ADRs](docs/adr/ADR-001-zero-dependency-architecture.md), and [CHANGELOG.md](CHANGELOG.md).
