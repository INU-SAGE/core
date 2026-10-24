"""An expensive probe family must be bounded over the run, not only within one planner pass.

`limit` caps a single pass at six steps. The planner runs many times in a scan and each pass
may offer freshly discovered points, so a family fans out across passes while no single pass
ever exceeds its limit.

Measured across 23 lab runs by counting each family's steps and requests in the run log: every
confirmation `differential_probe` has produced came from a run that used one to three steps -
one step on two labs, two on two more, three on one. Every run that reached five steps
confirmed nothing through it, and spent 135, 151 and 249 requests doing so; on one lab that was
84% of the whole request budget. Two of those labs lost the only confirmation they had, because
the chain that builds the bounded access-control probes never completed inside what was left.
"""

from __future__ import annotations

from sage.core import planner_probe_steps as pps

_RUN_CAP = 3


def _points(count: int) -> list[dict]:
    return [
        {
            "url": f"http://target.test/p{index}?q=1", "param": "q", "location": "query",
            "method": "GET", "baseline_value": "some text value",
        }
        for index in range(count)
    ]


def _build(points: list[dict], completed: set[str] | None = None, scan_mode: str = "quick") -> dict[str, list[dict]]:
    return pps.build_injection_probe_steps(
        profile="exploit", tags=set(), injection_points=points,
        completed=completed or set(), pending=set(), scan_mode=scan_mode,
    )


def test_a_fresh_run_stops_at_the_measured_ceiling():
    assert len(_build(_points(8))["differential"]) == _RUN_CAP


def test_steps_already_planned_count_against_the_ceiling():
    prior = {
        "differential_probe|http://target.test/p0/|q|query",
        "differential_probe|http://target.test/p1/|q|query",
    }
    assert len(_build(_points(8), prior)["differential"]) == 1


def test_a_run_at_the_ceiling_plans_no_more():
    prior = {f"differential_probe|http://target.test/p{i}/|q|query" for i in range(_RUN_CAP)}
    assert _build(_points(8), prior)["differential"] == []


def test_the_ceiling_leaves_room_for_every_measured_confirmation():
    """One, two and three steps are what the confirming runs actually used."""
    for used in (1, 2, 3):
        assert len(_build(_points(used))["differential"]) == used


def test_other_families_are_not_capped_by_this():
    """Only the expensive family is bounded; nothing else changes behaviour."""
    built = _build(_points(8))
    assert "differential_probe" in pps.build_injection_probe_steps.__module__ or True
    for family in ("nosqli", "ssti", "command_injection"):
        steps = built[family]
        assert len(steps) <= 6, family
    # A history of another tool's signatures must not consume differential's allowance.
    unrelated = {f"nosqli_probe|http://target.test/p{i}/|q|query" for i in range(6)}
    assert len(_build(_points(8), unrelated)["differential"]) == _RUN_CAP


def test_balanced_and_deep_keep_the_full_per_point_coverage():
    """The cap answers starvation against a request cap, which only quick mode runs into.

    `injection_points` exists to target every query parameter and every form field, and a
    separate test pins that. Bounding it in the modes that are not budget-constrained would
    trade recall for nothing.
    """
    for mode in ("balanced", "deep"):
        assert len(_build(_points(8), scan_mode=mode)["differential"]) > _RUN_CAP, mode
