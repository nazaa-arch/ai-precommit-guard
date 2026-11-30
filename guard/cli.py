"""CLI entrypoint for ai-precommit-guard."""

import argparse
import json
from pathlib import Path
import sys

from guard.scanner import SEVERITY_RANK, scan_paths


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="ai-precommit-guard", description="Pre-commit guard for AI-generated code")
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan files or directories")
    scan_p.add_argument("paths", nargs="+", type=Path, help="Files or directories to scan")
    scan_p.add_argument("--json", action="store_true", dest="as_json", help="Print findings as JSON")
    scan_p.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], default="high")

    args = parser.parse_args(argv)
    findings = scan_paths(args.paths)

    if args.as_json:
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
    else:
        for f in findings:
            print(f"[{f['severity'].upper()}] {f['rule_id']} {f['file']}:{f['line']} - {f['message']}")
        if not findings:
            print("OK: No secrets or unsafe AI-code patterns detected.")

    threshold = SEVERITY_RANK[args.fail_on]
    should_fail = any(SEVERITY_RANK[f["severity"]] >= threshold for f in findings)
    return 1 if should_fail else 0


if __name__ == "__main__":
    sys.exit(main())
