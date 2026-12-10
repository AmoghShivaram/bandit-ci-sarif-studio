def gate_findings(findings: list[dict], max_high: int = 0) -> dict:
    highs = [f for f in findings if f.get("severity") == "HIGH"]
    return {"passed": len(highs) <= max_high, "high_count": len(highs)}
