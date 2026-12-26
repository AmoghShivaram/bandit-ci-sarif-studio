"""Build a SARIF 2.1.0 log from normalised Bandit findings."""

from __future__ import annotations

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

# SARIF uses its own levels. Bandit severities map onto them one to one.
LEVELS = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def to_sarif(findings: list[dict], tool_version: str) -> dict:
    """Return a SARIF 2.1.0 document as a plain dict, ready for json.dump."""
    rules: dict[str, dict] = {}
    results = []
    for finding in findings:
        rule_id = finding["rule_id"]
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": finding["rule_name"] or rule_id,
                "shortDescription": {"text": finding["rule_name"] or rule_id},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": LEVELS[finding["severity"]],
                "message": {"text": finding["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding["file"].replace("\\", "/")},
                            # Bandit columns start at 0, SARIF columns start at 1.
                            "region": {
                                "startLine": finding["line"],
                                "startColumn": finding["column"] + 1,
                            },
                        }
                    }
                ],
                "properties": {
                    "severity": finding["severity"],
                    "confidence": finding["confidence"],
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "bandit-ci-sarif-studio",
                        "version": tool_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
