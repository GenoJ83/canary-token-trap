"""CLI entrypoint (`canary-trap`) for minting honey-tokens, deploying decoy bait, and scanning logs."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from src import __version__
from src.core.registry import CanaryRegistry
from src.engine.correlator import CanaryLogScanner, render_decoy_dotenv


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="canary-trap", description="Defensive Canary Token Tripwire & Intrusion Detector")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_gen = sub.add_parser("generate", help="Mint a synthetic canary token into a registry JSON")
    p_gen.add_argument("--id", required=True, dest="token_id")
    p_gen.add_argument("--type", required=True, choices=["API_KEY", "DB_URI", "WEB_URL", "ENV_SECRET"], dest="token_type")
    p_gen.add_argument("--placement", required=True, help="Where the bait token is planted")
    p_gen.add_argument("--seed", default="lab-seed")
    p_gen.add_argument("--registry", required=True)
    p_gen.add_argument("--json", action="store_true")

    p_bait = sub.add_parser("deploy-bait", help="Render a decoy .env bait file from registry tokens")
    p_bait.add_argument("--registry", required=True)
    p_bait.add_argument("--output", "-o", required=True)

    p_scan = sub.add_parser("scan-logs", help="Scan access/SIEM log for triggered canary tokens (exits 1 on hit)")
    p_scan.add_argument("--registry", required=True)
    p_scan.add_argument("--log", required=True)
    p_scan.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "generate":
        reg_path = pathlib.Path(args.registry)
        reg = CanaryRegistry.load(reg_path) if reg_path.exists() else CanaryRegistry()
        tok = reg.mint(args.token_id, args.token_type, args.placement, args.seed)
        reg.save(reg_path)
        if args.json:
            print(json.dumps(tok.to_dict(), indent=2))
        else:
            print(f"Minted canary token {tok.token_id} ({tok.token_type}) -> {tok.value}")
        return 0

    if args.command == "deploy-bait":
        reg = CanaryRegistry.load(args.registry)
        out = pathlib.Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_decoy_dotenv(reg.tokens), encoding="utf-8")
        print(f"Wrote {len(reg.tokens)} decoy token(s) to {out}")
        return 0

    reg = CanaryRegistry.load(args.registry)
    alerts = CanaryLogScanner.scan_file(args.log, reg.tokens)
    if args.json:
        print(json.dumps({"alert_count": len(alerts), "alerts": [a.to_dict() for a in alerts]}, indent=2))
    else:
        print(f"Canary Tripwire Log Scan ({args.log} — {len(reg.tokens)} tokens checked)")
        if not alerts:
            print("  CLEAR: 0 canary tokens triggered.")
        else:
            for a in alerts:
                print(f"  [{a.severity}] {a.token_id} ({a.token_type}) triggered at {a.log_file}:{a.line_number} [placement={a.placement}]")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
