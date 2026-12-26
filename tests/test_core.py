import json
from pathlib import Path

import pytest

from bandit_studio.core import gate_findings, parse_bandit_json, run_bandit

FIXTURES = Path(__file__).parent / "fixtures"


def item(**overrides):
    base = {
        "test_id": "B101",
        "test_name": "assert_used",
        "issue_severity": "LOW",
        "issue_confidence": "HIGH",
        "issue_text": "Use of assert detected.",
        "filename": "app/x.py",
        "line_number": 3,
        "col_offset": 4,
    }
    base.update(overrides)
    return base


def test_gate_passes_without_high_findings():
    assert gate_findings([{"severity": "LOW"}])["passed"] is True
    assert gate_findings([{"severity": "LOW"}])["low_count"] == 1
    assert gate_findings([])["passed"] is True


def test_gate_counts_high_against_max_high():
    assert gate_findings([{"severity": "HIGH"}])["passed"] is False
    findings = [{"severity": "HIGH"}, {"severity": "HIGH"}]
    assert gate_findings(findings, max_high=1)["passed"] is False
    assert gate_findings(findings, max_high=2)["passed"] is True
    with pytest.raises(ValueError):
        gate_findings([], max_high=-1)


def test_parse_maps_bandit_fields_to_flat_findings():
    [finding] = parse_bandit_json({"results": [item(issue_severity="medium")]})
    assert finding["severity"] == "MEDIUM"
    assert finding["rule_id"] == "B101"
    assert finding["file"] == "app/x.py"
    assert finding["line"] == 3
    assert finding["column"] == 4


def test_parse_rejects_bad_reports():
    with pytest.raises(ValueError, match="JSON object"):
        parse_bandit_json(["not", "a", "report"])
    with pytest.raises(ValueError, match="results"):
        parse_bandit_json({"errors": []})
    broken = item()
    del broken["issue_text"]
    with pytest.raises(ValueError, match="issue_text"):
        parse_bandit_json({"results": [broken]})
    with pytest.raises(ValueError, match="unknown severity"):
        parse_bandit_json({"results": [item(issue_severity="CRITICAL")]})
    with pytest.raises(ValueError, match="lines start at 1"):
        parse_bandit_json({"results": [item(line_number=0)]})
    with pytest.raises(ValueError, match="negative column"):
        parse_bandit_json({"results": [item(col_offset=-1)]})


def test_run_bandit_finds_shell_injection_as_high():
    findings = run_bandit(FIXTURES / "vulnerable.py")
    high = [f for f in findings if f["severity"] == "HIGH"]
    assert [f["rule_id"] for f in high] == ["B602"]
    assert high[0]["line"] == 6


def test_run_bandit_returns_nothing_for_clean_file():
    assert run_bandit(FIXTURES / "clean.py") == []


def test_run_bandit_missing_path_raises():
    with pytest.raises(FileNotFoundError):
        run_bandit(FIXTURES / "does_not_exist.py")
