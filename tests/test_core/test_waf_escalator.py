from __future__ import annotations

from sage.core.waf_escalator import bypass_payloads, looks_blocked


def test_looks_blocked_on_status_and_markers():
    assert looks_blocked(403, "") is True
    assert looks_blocked(406, "") is True
    assert looks_blocked(200, "Request blocked by Web Application Firewall") is True
    assert looks_blocked(200, "normal listing") is False


def test_heuristic_bypass_variants_evade_keyword_filter():
    variants = bypass_payloads("1 UNION SELECT 1")
    # A comment-injected variant that no longer contains the raw "UNION SELECT" signature.
    assert any("/**/" in v and "UNION SELECT" not in v for v in variants)
    assert variants  # non-empty even without an LLM


def test_llm_bypass_used_when_available():
    class _LLM:
        def generate_json(self, system, user):
            return {"payloads": ["1 UnItY", "1/*x*/UNION/*x*/SELECT/*x*/1"]}

    out = bypass_payloads("1 UNION SELECT 1", llm=_LLM())
    assert "1/*x*/UNION/*x*/SELECT/*x*/1" in out


def test_llm_error_falls_back_to_heuristic():
    class _Boom:
        def generate_json(self, system, user):
            raise RuntimeError("down")

    assert bypass_payloads("1 UNION SELECT 1", llm=_Boom())  # heuristic still returns
