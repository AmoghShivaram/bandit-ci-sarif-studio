"""Command line: scan a path with Bandit, optionally write SARIF, and gate the build."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import gate_findings, run_bandit
from .sarif import to_sarif

EXIT_PASSED = 0
EXIT_GATE_FAILED = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bandit_studio",
        description="Run Bandit, write SARIF 2.1.0, and fail the build on HIGH findings.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a file or folder")
    scan.add_argument("target", help="Python file or folder to scan")
    scan.add_argument("--sarif", metavar="PATH", help="write a SARIF 2.1.0 report here")
    scan.add_argument(
        "--max-high",
        type=int,
        default=0,
        help="HIGH findings allowed before the gate fails (default: 0)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        findings = run_bandit(args.target)
        verdict = gate_findings(findings, max_high=args.max_high)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    for finding in findings:
        print(
            f"{finding['severity']:<6} {finding['rule_id']} {finding['rule_name']} "
            f"{finding['file']}:{finding['line']}"
        )

    if args.sarif:
        out = Path(args.sarif)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(to_sarif(findings, __version__), indent=2) + "\n", encoding="utf-8")

    status = "PASSED" if verdict["passed"] else "FAILED"
    print(
        f"gate: {status} ({verdict['high_count']} HIGH, {verdict['medium_count']} MEDIUM, "
        f"{verdict['low_count']} LOW, allowed HIGH: {verdict['max_high']})"
    )
    return EXIT_PASSED if verdict["passed"] else EXIT_GATE_FAILED


if __name__ == "__main__":
    raise SystemExit(main())
