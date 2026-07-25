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


def _resolver(mapping):
    def resolve(host, port, **kwargs):
        value = mapping.get(host)
        if isinstance(value, Exception):
            raise value
        return [(2, 1, 6, "", (ip, port)) for ip in (value or [])]

    return resolve


def test_scope_guard_checks_resolved_private_ip_against_cidr():
    guard = ScopeGuard(resolver=_resolver({"app.example.com": ["10.0.0.8"]}))

    denied = guard.evaluate("https://app.example.com/", ["*.example.com"])
    allowed = guard.evaluate("https://app.example.com/", ["*.example.com", "10.0.0.0/24"])

    assert denied.allowed is False
    assert denied.reason == "resolved_ip_not_allowlisted"
    assert allowed.allowed is True
    assert allowed.resolved_ips == ("10.0.0.8",)


def test_scope_guard_pins_dns_answers_for_the_run():
    answers = [["203.0.113.10"], ["203.0.113.11"]]

    def changing_resolver(host, port, **kwargs):
        return [(2, 1, 6, "", (ip, port)) for ip in answers.pop(0)]

    guard = ScopeGuard(resolver=changing_resolver)
    first = guard.evaluate("https://app.example.com/", ["app.example.com", "203.0.113.0/24"])
    second = guard.evaluate("https://app.example.com/", ["app.example.com", "203.0.113.0/24"])

    assert first.allowed is True
    assert second.allowed is False
    assert second.reason == "dns_pin_mismatch"


def test_scope_guard_normalizes_url_and_port_rules():
    guard = ScopeGuard()
    assert guard.allow("https://example.com/path", ["https://example.com:443/root"]) is True
    assert guard.allow("https://api.example.com", ["example.com:443"]) is False


def test_scope_guard_allows_hostname_when_every_answer_is_inside_cidr():
    guard = ScopeGuard(resolver=_resolver({"internal.example": ["10.10.0.4"]}))
    decision = guard.evaluate("https://internal.example/", ["10.10.0.0/24"])
    assert decision.allowed is True
