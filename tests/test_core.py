from bandit_studio.core import gate_findings

def test_gate_passes():
    assert gate_findings([{"severity": "LOW"}])["passed"] is True

def test_gate_fails():
    assert gate_findings([{"severity": "HIGH"}])["passed"] is False
