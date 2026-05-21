from sage.core.policy import SafetyApprovalGate
from sage.core.scope_guard import ScopeGuard


def test_policy_requires_force_for_high_risk():
    gate = SafetyApprovalGate()
    step = {"destructive": False, "high_risk": True}
    assert gate.allow(step, profile="safe", force=False) is False
    assert gate.allow(step, profile="safe", force=True) is True


def test_policy_allows_high_risk_in_exploit_profile():
    gate = SafetyApprovalGate()
    step = {"destructive": False, "high_risk": True}
    assert gate.allow(step, profile="exploit", force=False) is True


def test_scope_guard_allows_matching_wildcard_and_blocks_other():
    guard = ScopeGuard()
    assert guard.allow("api.example.com", allowlist=["*.example.com"]) is True
    assert guard.allow("evil.com", allowlist=["*.example.com"]) is False
