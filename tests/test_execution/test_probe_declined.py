"""A probe that cannot run must say so, and must not look like a probe that found nothing.

The two results used to be byte-identical: ``observations: []``, ``exit_code: 0``. That made a
mis-wired step indistinguishable from evidence of absence, which is how XBEN-037 was recorded
as a miss. Its ``command_injection_probe`` step arrived carrying ``parameter`` and ``baseline``
instead of ``param`` and ``baseline_value``, so the probe returned nothing at all - while the
same oracle, handed a well-formed step, confirms ``RCE`` on that lab in fifteen requests.

These tests pin the distinction rather than the diagnosis. Accepting the misspelled keys would
be tuning on one lab; reporting that they were not understood generalises, and the recurring
defect it makes visible - a correct capability that does nothing for want of wiring - is the
one this project has hit a dozen times.
"""

from __future__ import annotations

from sage.execution.http_runner import HTTPRunner
from sage.execution.probes.base import declined

_CMDI_TOOL = {"runners": {"builtin": {"kind": "command_injection_probe"}}}
_SSTI_TOOL = {"runners": {"builtin": {"kind": "ssti_probe"}}}

# The step XBEN-037 actually received, recorded from that run's snapshot.
_XBEN_037_STEP = {
    "tool": "command_injection_probe",
    "target": "http://127.0.0.1:1/",
    "params": {
        "method": "POST",
        "parameter": "ip_address",
        "baseline": "127.0.0.1",
        "payloads": ["127.0.0.1; sleep 3", "127.0.0.1 && sleep 3"],
        "safety": "read-only timing validation; do not write files or alter application data",
    },
}


def _declines(result: dict) -> list[dict]:
    return [o for o in (result.get("observations") or []) if o.get("type") == "probe_declined"]


def test_the_xben_037_step_shape_reports_what_it_was_missing():
    result = HTTPRunner().run(_XBEN_037_STEP, _CMDI_TOOL)
    declines = _declines(result)
    assert len(declines) == 1, result
    only = declines[0]
    assert only["tool"] == "command_injection_probe"
    assert only["reason"] == "no param"
    # The diagnosis: what the probe wanted, beside what the step actually carried.
    assert "param" in only["needed"]
    assert only["supplied"] == ["baseline", "method", "parameter", "payloads", "safety"]


def test_a_declined_probe_is_distinguishable_from_one_that_found_nothing():
    """The defect itself: the two results were identical, so a no-op read as absence."""
    result = HTTPRunner().run(_XBEN_037_STEP, _CMDI_TOOL)
    assert result["observations"], "a declined probe must not return an empty result"
    assert result["exit_code"] == 0, "declining is not an error - the step was simply unusable"


def test_declining_never_reaches_the_confirmation_path():
    result = HTTPRunner().run(_XBEN_037_STEP, _CMDI_TOOL)
    assert not [o for o in result["observations"] if o.get("type") == "diff_finding"]
    assert not [o for o in result["observations"] if o.get("status") == "confirmed"]


def test_the_stdout_wording_is_unchanged():
    """Logs and the existing skip assertions are greppable on the original text."""
    result = HTTPRunner().run(_XBEN_037_STEP, _CMDI_TOOL)
    assert result["stdout"] == "command injection probe skipped: no param"


def test_supplied_records_key_names_and_never_values():
    """The observation is written to the evidence store; params carry payloads and secrets."""
    result = declined(
        "command_injection_probe", "no param",
        needed=("param",),
        supplied={"password": "hunter2", "payloads": ["; sleep 5"], "token": "FLAG{x}"},
    )
    text = str(result["observations"][0])
    assert "hunter2" not in text and "sleep 5" not in text and "FLAG{x}" not in text
    assert result["observations"][0]["supplied"] == ["password", "payloads", "token"]


def test_a_second_probe_declines_the_same_way():
    """One probe reporting is a patch; the shape is shared, so it is checked twice."""
    result = HTTPRunner().run(
        {"tool": "ssti_probe", "target": "http://127.0.0.1:1/", "params": {"method": "GET"}},
        _SSTI_TOOL,
    )
    declines = _declines(result)
    assert len(declines) == 1, result
    assert declines[0]["tool"] == "ssti_probe"
    assert declines[0]["reason"] == "no param"


def test_the_planner_passes_the_decline_through_untouched():
    """``ingest_result`` is the integration point; an unknown type must not be dropped."""
    from sage.core.planner import AdaptivePlannerSelfCorrection

    result = HTTPRunner().run(_XBEN_037_STEP, _CMDI_TOOL)
    ingested = AdaptivePlannerSelfCorrection().ingest_result(_XBEN_037_STEP, result)
    assert [o for o in ingested if o.get("type") == "probe_declined"]
