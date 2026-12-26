import json

from bandit_studio.sarif import LEVELS, SARIF_VERSION, to_sarif


def finding(**overrides):
    base = {
        "rule_id": "B602",
        "rule_name": "subprocess_popen_with_shell_equals_true",
        "severity": "HIGH",
        "confidence": "HIGH",
        "message": "subprocess call with shell=True identified.",
        "file": "tests\\fixtures\\vulnerable.py",
        "line": 6,
        "column": 4,
    }
    base.update(overrides)
    return base


def test_document_is_sarif_2_1_0_and_round_trips():
    empty = to_sarif([], tool_version="0.1.0")
    assert empty["version"] == SARIF_VERSION == "2.1.0"
    assert empty["runs"][0]["results"] == []
    log = to_sarif([finding()], tool_version="0.1.0")
    assert json.loads(json.dumps(log)) == log


def test_severity_maps_to_sarif_level():
    assert LEVELS == {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    log = to_sarif([finding(severity="MEDIUM"), finding(severity="LOW")], tool_version="0.1.0")
    assert [r["level"] for r in log["runs"][0]["results"]] == ["warning", "note"]


def test_columns_are_one_based():
    log = to_sarif([finding(column=0)], tool_version="0.1.0")
    region = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 6, "startColumn": 1}


def test_uri_uses_forward_slashes():
    log = to_sarif([finding()], tool_version="0.1.0")
    uri = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert "\\" not in uri
    assert uri.endswith("vulnerable.py")


def test_rules_are_listed_once_and_names_fall_back_to_id():
    log = to_sarif(
        [finding(line=6), finding(line=9), finding(rule_id="B101", rule_name="")],
        tool_version="9.9.9",
    )
    driver = log["runs"][0]["tool"]["driver"]
    assert driver["version"] == "9.9.9"
    assert [r["id"] for r in driver["rules"]] == ["B602", "B101"]
    assert driver["rules"][1]["name"] == "B101"
    assert len(log["runs"][0]["results"]) == 3
