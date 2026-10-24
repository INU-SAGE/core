"""Deterministic injection-probe selection for the adaptive planner."""

from __future__ import annotations

from typing import Callable

from sage.core import (
    command_injection_scorer,
    nosqli_scorer,
    oob_payloads,
    planner_payloads,
    planner_steps,
    probe_scorer,
    ssti_scorer,
)


ProbeBuilder = Callable[[str, str, str, str, str], dict | None]
RationaleBuilder = Callable[[dict], str]


def _probe_steps(
    *,
    tool: str,
    build: ProbeBuilder,
    rationale: RationaleBuilder,
    injection_points: list[dict],
    tags: set[str],
    completed: set[str],
    pending: set[str],
    limit: int,
    generic_fallback_limit: int = 0,
    run_limit: int | None = None,
) -> list[dict]:
    steps: list[dict] = []
    # `limit` bounds a single planner pass. The planner runs many times in a scan and each
    # pass may offer fresh points, so an expensive family fans out across passes even though
    # no pass exceeds its limit. `run_limit` bounds the whole run by counting the signatures
    # already planned or completed for this tool.
    if run_limit is not None:
        already = sum(1 for signature in (completed | pending) if signature.startswith(f"{tool}|"))
        limit = min(limit, max(0, run_limit - already))
        if limit <= 0:
            return steps
    ranked = [
        (planner_payloads.probe_priority(tool, point, tags), index, point)
        for index, point in enumerate(injection_points)
    ]
    specific = sorted(
        (item for item in ranked if item[0] > 1),
        key=lambda item: (-item[0], item[1]),
    )
    generic = sorted(
        (item for item in ranked if item[0] == 1),
        key=lambda item: item[1],
    )
    def emit(candidates: list[tuple[int, int, dict]]) -> None:
        for _, _, point in candidates:
            if len(steps) >= limit:
                break
            # The password field itself is not an injection point worth a payload: apps hash
            # it before it reaches a query (XBEN-039 wraps it in MD5), so a quote never
            # survives to the statement. Its *companions* are, and they used to be refused
            # along with it, because a field-only POST dropped the rest of the form and the
            # app's vulnerable branch was never reached. The body template below carries them,
            # so only the password field is skipped now.
            if point["location"] == "data" and "password" in point["param"].lower():
                continue
            params = build(
                point["url"],
                point["param"],
                point["location"],
                point["baseline_value"],
                point["method"],
            )
            if params is None:
                continue
            companions = [
                field for field in (point.get("form_fields") or [])
                if field and field != point["param"]
            ]
            if point["location"] == "data" and companions:
                params["form_template"] = {
                    field: planner_payloads.baseline_value_for_field(field) for field in companions
                }
            step = planner_steps.render_step(tool, params["url"], params)
            step["planner_source"] = "heuristic"
            step["planner_rationale"] = rationale(point)
            signature = planner_steps.step_signature(step)
            if signature in completed or signature in pending:
                continue
            steps.append(step)
            pending.add(signature)

    emit(specific)
    # A point can rank high and then be dropped by one of the guards above - most often a
    # `password` field, which scores 60 and is then skipped because a field-only POST cannot
    # replay the form's companion credentials. The selection used to be `specific if specific
    # else generic[...]`, so one such point consumed the whole selection and suppressed the
    # generic fallback, and the family produced no step at all. Replaying the planner on 37
    # development labs' own recorded observations: six lost `differential_probe` entirely this
    # way - XBEN-001, 014, 019, 024, 043, 090 - and with it the only path-traversal and SQL
    # oracle in the run. XBEN-019 is the clearest: it discovered `/resource?filename=`, sent
    # `flag.txt` guesses through plain `http_request`, and never ran the probe that would have
    # asked for /etc/passwd, which is what its oracle recognises.
    #
    # The fallback now applies when the specific pass produced nothing, rather than when there
    # was nothing specific to try. Labs that already get a step are unaffected, so this adds no
    # request anywhere it was not already missing one.
    if not steps and generic_fallback_limit:
        emit(generic[:generic_fallback_limit])
    return steps


def _differential_params(url: str, param: str, location: str, baseline: str, method: str) -> dict:
    params = planner_payloads.differential_probe_params_at(
        url, param, location, baseline, method
    )
    params["waf_escalate"] = True
    return params


def build_injection_probe_steps(
    *,
    profile: str,
    tags: set[str],
    injection_points: list[dict],
    completed: set[str],
    pending: set[str],
    scan_mode: str = "balanced",
) -> dict[str, list[dict]]:
    """Build each deterministic probe family in the original scheduling order."""

    def build(
        tool: str,
        builder: ProbeBuilder,
        rationale: RationaleBuilder,
        *,
        enabled: bool,
        generic_fallback_limit: int = 0,
    ) -> list[dict]:
        if not enabled:
            return []
        return _probe_steps(
            tool=tool,
            build=builder,
            rationale=rationale,
            injection_points=injection_points,
            tags=tags,
            completed=completed,
            pending=pending,
            limit=6,
            generic_fallback_limit=generic_fallback_limit,
            run_limit=run_limits.get(tool),
        )

    # Measured across 23 lab runs by counting each family's steps and requests in the run log.
    # Every confirmation differential_probe has ever produced came from a run that used one to
    # three steps; every run that reached five confirmed nothing through it and spent 135, 151
    # and 249 requests doing so - on one lab 84% of the whole request budget. Two of those labs
    # lost the only confirmation they had, because the discovery chain that builds the bounded
    # access-control probes never completed inside what was left.
    # Quick mode only. The harm measured is starvation against a request cap, and every run
    # that showed it was a quick scan; balanced and deep keep the full per-point coverage that
    # `injection_points` exists to provide, which a test pins separately.
    run_limits = {"differential_probe": 3} if str(scan_mode).lower() == "quick" else {}

    return {
        "differential": build(
            "differential_probe",
            _differential_params,
            lambda point: (
                f"differential validation probe on '{point['param']}' ({point['location']})"
            ),
            enabled=profile in {"normal", "exploit"},
            generic_fallback_limit=1,
        ),
        "oob": build(
            "oob_probe",
            oob_payloads.oob_probe_params_at,
            lambda point: f"out-of-band probe on '{point['param']}' ({point['location']})",
            enabled=profile == "exploit",
        ),
        "misconfig": build(
            "misconfig_probe",
            probe_scorer.misconfig_probe_params_at,
            lambda point: (
                f"misconfiguration probe (redirect/CORS/CRLF) on '{point['param']}'"
            ),
            enabled=profile in {"normal", "exploit"},
        ),
        "ssti": build(
            "ssti_probe",
            ssti_scorer.ssti_probe_params_at,
            lambda point: (
                f"server-side template injection probe on '{point['param']}' "
                f"({point['location']})"
            ),
            enabled=profile == "exploit",
            generic_fallback_limit=1,
        ),
        "command_injection": build(
            "command_injection_probe",
            command_injection_scorer.command_injection_probe_params_at,
            lambda point: (
                f"command/argument injection probe on '{point['param']}' ({point['location']})"
            ),
            enabled=profile == "exploit",
            generic_fallback_limit=1,
        ),
        "nosqli": build(
            "nosqli_probe",
            nosqli_scorer.nosqli_probe_params_at,
            lambda point: (
                f"NoSQL operator injection probe on '{point['param']}' ({point['location']})"
            ),
            enabled=profile == "exploit",
            generic_fallback_limit=1,
        ),
    }
