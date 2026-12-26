"""Run Bandit, turn its JSON report into flat findings, and gate on severity."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SEVERITIES = ("HIGH", "MEDIUM", "LOW")
# Bandit exits 0 when it finds nothing and 1 when it reports issues.
# Anything else means Bandit itself failed.
BANDIT_OK_EXIT_CODES = (0, 1)


def parse_bandit_json(data: object) -> list[dict]:
    """Turn a Bandit JSON report into a list of findings.

    Raises ValueError when the report does not have the shape Bandit writes.
    """
    if not isinstance(data, dict):
        raise ValueError("Bandit report must be a JSON object")
    results = data.get("results")
    if not isinstance(results, list):
        raise ValueError("Bandit report has no 'results' list")

    findings = []
    for index, item in enumerate(results):
        if not isinstance(item, dict):
            raise ValueError(f"result {index} is not an object")
        try:
            severity = str(item["issue_severity"]).upper()
            finding = {
                "rule_id": str(item["test_id"]),
                "rule_name": str(item.get("test_name", "")),
                "severity": severity,
                "confidence": str(item.get("issue_confidence", "")).upper(),
                "message": str(item["issue_text"]),
                "file": str(item["filename"]),
                "line": int(item["line_number"]),
                "column": int(item.get("col_offset", 0)),
            }
        except KeyError as exc:
            raise ValueError(f"result {index} is missing {exc.args[0]}") from exc
        if severity not in SEVERITIES:
            raise ValueError(f"result {index} has unknown severity {severity!r}")
        if finding["line"] < 1:
            raise ValueError(f"result {index} has line {finding['line']}, lines start at 1")
        if finding["column"] < 0:
            raise ValueError(f"result {index} has a negative column")
        findings.append(finding)
    return findings


def run_bandit(target: str | Path) -> list[dict]:
    """Scan a file or folder with the installed Bandit and return its findings."""
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"no such file or folder: {path}")

    proc = subprocess.run(
        [sys.executable, "-m", "bandit", "-q", "-f", "json", "-r", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in BANDIT_OK_EXIT_CODES:
        detail = proc.stderr.strip() or "no error output"
        raise RuntimeError(f"bandit failed with exit code {proc.returncode}: {detail}")

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"bandit did not print valid JSON: {exc}") from exc
    return parse_bandit_json(data)


def gate_findings(findings: list[dict], max_high: int = 0) -> dict:
    """Pass when there are at most `max_high` HIGH findings."""
    if max_high < 0:
        raise ValueError("max_high cannot be negative")
    counts = {level: 0 for level in SEVERITIES}
    for finding in findings:
        counts[finding["severity"]] += 1
    return {
        "passed": counts["HIGH"] <= max_high,
        "high_count": counts["HIGH"],
        "medium_count": counts["MEDIUM"],
        "low_count": counts["LOW"],
        "max_high": max_high,
    }
