import json
from pathlib import Path

from bandit_studio.__main__ import EXIT_ERROR, EXIT_GATE_FAILED, EXIT_PASSED, main

FIXTURES = Path(__file__).parent / "fixtures"


def test_gate_fails_on_vulnerable_fixture(capsys):
    code = main(["scan", str(FIXTURES / "vulnerable.py")])
    out = capsys.readouterr().out
    assert code == EXIT_GATE_FAILED
    assert "B602" in out
    assert "gate: FAILED (1 HIGH" in out


def test_gate_passes_on_clean_fixture(capsys):
    code = main(["scan", str(FIXTURES / "clean.py")])
    assert code == EXIT_PASSED
    assert "gate: PASSED (0 HIGH" in capsys.readouterr().out


def test_max_high_lets_known_finding_through(capsys):
    code = main(["scan", str(FIXTURES / "vulnerable.py"), "--max-high", "1"])
    assert code == EXIT_PASSED


def test_sarif_file_is_written_and_valid(tmp_path, capsys):
    out = tmp_path / "nested" / "report.sarif"
    main(["scan", str(FIXTURES / "vulnerable.py"), "--sarif", str(out)])
    log = json.loads(out.read_text(encoding="utf-8"))
    assert log["version"] == "2.1.0"
    results = log["runs"][0]["results"]
    errors = [r for r in results if r["level"] == "error"]
    assert [r["ruleId"] for r in errors] == ["B602"]
    assert "B602" in [r["ruleId"] for r in results]


def test_missing_path_is_an_error_not_a_pass(capsys):
    code = main(["scan", str(FIXTURES / "nope.py")])
    assert code == EXIT_ERROR
    assert "no such file or folder" in capsys.readouterr().err


def test_negative_max_high_is_an_error(capsys):
    code = main(["scan", str(FIXTURES / "clean.py"), "--max-high", "-2"])
    assert code == EXIT_ERROR
    assert "cannot be negative" in capsys.readouterr().err
