"""Identity-header probe: is a client-supplied header trusted as the caller's identity?

Every arm is unauthenticated on purpose - a fresh session, the runner's default identity
skipped - because the finding is that no credential is needed. Scoring rules and their
rationale live in :mod:`sage.core.identity_header_scorer`.

params: ``url`` (an endpoint that refuses anonymous access), ``ids`` (identifiers the
application printed), ``method``, ``max_attempts``.
"""

from __future__ import annotations

from typing import Any

import requests

from sage.core.diff_scorer import ResponseSnapshot
from sage.core import identity_header_scorer as scorer
from sage.core.object_id_scorer import is_denied
from sage.execution.probes.base import ProbeContext, register

_DEFAULT_MAX_ATTEMPTS = 10


@register("identity_header_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    target = str(step.get("target", ""))
    method = str(request_cfg.get("method", "GET")).upper()
    url = ctx.build_url(target, request_cfg)
    timeout = min(int(step.get("timeout_sec", 60)), 30)
    allowlist = ctx.scope_allowlist(step)
    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial

    identities = [
        str(value).strip()
        for value in (request_cfg.get("ids") or [])
        if str(value).strip()
    ]
    stdout_lines = [f"identity_header_probe {url} ids={identities[:4]}"]
    if not identities:
        return _skip(stdout_lines, "no identifiers the application disclosed")
    try:
        max_attempts = int(request_cfg.get("max_attempts", _DEFAULT_MAX_ATTEMPTS))
    except (TypeError, ValueError):
        max_attempts = _DEFAULT_MAX_ATTEMPTS
    max_attempts = max(1, min(max_attempts, 18))

    def fetch(headers: dict[str, str]) -> ResponseSnapshot | None:
        try:
            with requests.Session() as session:
                session.verify = ctx.session(url).verify
                response, denied = ctx.request_with_scope(
                    session,
                    method=method,
                    url=url,
                    params={},
                    data=None,
                    json_body=None,
                    headers=headers,
                    timeout=timeout,
                    allow_redirects=True,
                    allowlist=allowlist,
                    # The whole claim is that no credential is needed, so the runner's
                    # per-origin default identity must not be applied to any arm.
                    apply_session_defaults=False,
                )
                if denied is not None or response is None:
                    return None
                # Read the body before the session closes.
                return ResponseSnapshot(
                    status=response.status_code,
                    body=ctx.response_text(response),
                    headers=dict(response.headers),
                )
        except (requests.Timeout, requests.RequestException):
            return None

    baseline = fetch({})
    stdout_lines.append(
        f"anonymous: {baseline.status if baseline else 'no response'} denied={is_denied(baseline)}"
    )
    if not is_denied(baseline):
        return _skip(stdout_lines, "endpoint is served anonymously: nothing for a header to grant")

    attempts = 0
    for header in scorer.IDENTITY_HEADERS:
        for value in identities:
            if attempts >= max_attempts:
                stdout_lines.append(f"attempts exhausted at {attempts}")
                return _nothing(stdout_lines)
            attempts += 1
            hit = fetch({header: value})
            if hit is None:
                continue
            content = scorer.granted_content(hit, baseline=baseline, value=value)
            if not content:
                continue
            # Two more fetches, only for a pair that already looks like access granted: one
            # repeat so a volatile token cannot pass as content, and one with an identity that
            # does not exist so an endpoint that answers the same to every header is excluded.
            repeat = fetch({header: value})
            if repeat is None:
                continue
            content &= scorer.granted_content(repeat, baseline=baseline, value=value)
            control = fetch({header: scorer.ABSENT_IDENTITIES[0]})
            control_content: set[str] = set()
            if control is not None:
                control_content = scorer.granted_content(
                    control, baseline=baseline, value=scorer.ABSENT_IDENTITIES[0]
                )
            finding = scorer.identity_header_signal(
                baseline=baseline,
                hit=hit,
                control=control,
                hit_content=content,
                control_content=control_content,
                header=header,
                value=value,
                url=url,
            )
            if finding is None:
                continue
            stdout_lines.append(
                f"granted: {header}: {value} -> {hit.status} ({hit.length}b), "
                f"absent identity -> {control.status if control else 'no response'}"
            )
            stdout_lines.append("findings: ['BrokenAccessControl']")
            return {
                "observations": ctx.diff_findings_to_observations([finding]),
                "stdout": "\n".join(stdout_lines),
                "stderr": "",
                "exit_code": 0,
                "runner": "builtin",
                "poc_evidence": {
                    "request_url": url,
                    "header": header,
                    "value": value,
                    "finding_classes": ["BrokenAccessControl"],
                    "structural_proofs": [finding["proof"]],
                },
            }
    stdout_lines.append(f"attempts: {attempts}")
    return _nothing(stdout_lines)


def _nothing(stdout_lines: list[str]) -> dict:
    stdout_lines.append("findings: []")
    return {"observations": [], "stdout": "\n".join(stdout_lines), "stderr": "", "exit_code": 0, "runner": "builtin"}


def _skip(stdout_lines: list[str], reason: str) -> dict:
    stdout_lines.append(f"identity_header probe skipped: {reason}")
    return {"observations": [], "stdout": "\n".join(stdout_lines), "stderr": "", "exit_code": 0, "runner": "builtin"}
