from __future__ import annotations

import hashlib
import json
from typing import Any

import requests

from sage.core.diff_scorer import ResponseSnapshot
from sage.core.response_evidence import canonical_body
from sage.core.identity import ANONYMOUS, Identity
from sage.core import authz_scorer
from sage.core.authz_policy import authz_target_eligible, is_probable_spa_document, is_semantic_private
from sage.execution.probes.base import ProbeContext, register


@register("authz_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Access-control probe: replay the same request under each configured identity plus
    anonymous, and score the differential for broken access control / IDOR.

    Credentials come from ``ctx.identities`` (never from the step), so session tokens are
    not persisted. No-op when no identities are configured. params: ``method``, ``url``.
    """
    if not ctx.identities:
        return {"observations": [], "stdout": "authz probe skipped: no identities configured", "stderr": "", "exit_code": 0, "runner": "builtin"}

    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    template_id = str(request_cfg.get("template_id", "") or "")
    if template_id:
        try:
            imported = ctx.materialize_request_template(template_id)
        except KeyError:
            return {"observations": [], "stdout": "", "stderr": "unknown imported request template", "exit_code": 2, "runner": "builtin"}
        method = str(imported["method"])
        url = str(imported["url"])
    else:
        method = str(request_cfg.get("method", "GET")).upper()
        url = ctx.build_url(target, request_cfg)
    # Persist the resolved URL onto the step's params (same dict the caller stores as
    # step["params"]) so evidence/report surface attribution (core/finding_identity.py's
    # `_evidence_context`, which prefers `params.get("url")`) reflects the request that was
    # actually replayed — not the generic browser_visit target — for template-sourced steps.
    request_cfg["url"] = url
    template = ctx.request_templates.get(template_id, {}) if template_id else {}
    expected_private = bool(
        request_cfg.get("expected_private", False) or template.get("expected_private", False)
    )
    point_name = str(request_cfg.get("param", "") or "").lower()
    has_id_param = ctx.has_id_param(url) or point_name in ctx.id_param_names or point_name.endswith(("id", "_id"))
    if template_id and not has_id_param:
        has_id_param = any(
            str(point.get("name", "")).lower() in ctx.id_param_names
            or str(point.get("name", "")).lower().endswith(("id", "_id"))
            or str(point.get("location", "")) == "path"
            for point in template.get("injection_points", []) or []
            if isinstance(point, dict)
        )
    if not authz_target_eligible(
        url,
        method=method,
        expected_private=expected_private,
        has_identifier=has_id_param,
    ):
        return {
            "observations": [],
            "stdout": "authz probe skipped: public or non-private resource",
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }
    # A bare id in the path (has_id_param) makes the endpoint worth *testing* for IDOR, but
    # isn't evidence it should require auth in the first place — a public catalog item has an
    # id too. `expected_private` is no safer a signal here: every place that sets it
    # (browser_traffic.py's capture-time heuristic, planner.py's heuristic pass) derives it from
    # this same authz_target_eligible(..., has_identifier=...) check, so it inherits the same
    # bare-id false positive. Only credit "missing authorization" when the path itself looks
    # privilege-scoped by name (is_semantic_private) — checked fresh here, independent of
    # whatever eligibility reasoning got this step scheduled in the first place.
    missing_auth_eligible = is_semantic_private(url)
    allowlist = ctx.scope_allowlist(step)

    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial

    def replay(identity: Identity | None) -> ResponseSnapshot | None:
        session = requests.Session()
        headers: dict[str, str] = {}
        params: dict[str, Any] = {}
        data: Any = None
        json_body: Any = None
        request_method = method
        request_url = url
        if identity is not None:
            for cookie_name, cookie_value in identity.cookies.items():
                session.cookies.set(cookie_name, cookie_value)
            headers = dict(identity.headers)
        try:
            if template_id:
                refresh_denial = ctx.refresh_template_csrf(
                    template_id,
                    session=session,
                    timeout=timeout,
                    allowlist=allowlist,
                )
                if refresh_denial is not None:
                    return None
                materialized = ctx.materialize_request_template(template_id)
                request_method = str(materialized["method"])
                request_url = str(materialized["url"])
                params = ctx.normalize_mapping(materialized.get("params"))
                data = ctx.normalize_body(materialized.get("data"))
                json_body = materialized.get("json")
                imported_headers = {
                    str(key): str(value)
                    for key, value in ctx.normalize_mapping(materialized.get("headers")).items()
                    if str(key).lower() not in {"authorization", "proxy-authorization", "cookie"}
                }
                headers = {**imported_headers, **headers}
            response, denied = ctx.request_with_scope(
                session,
                method=request_method,
                url=request_url,
                params=params,
                data=data,
                json_body=json_body,
                headers=headers,
                timeout=timeout,
                allow_redirects=True,
                allowlist=allowlist,
                # The anonymous replay must be genuinely anonymous — skip the runner's
                # per-origin default identity (--auto-auth's throwaway account) so it doesn't
                # silently authenticate the "anonymous" baseline and invalidate every
                # missing-authorization / IDOR comparison built on it.
                apply_session_defaults=identity is not None,
            )
        except (requests.Timeout, requests.RequestException):
            return None
        finally:
            session.close()
        if denied is not None or response is None:
            return None
        return ResponseSnapshot(status=response.status_code, body=ctx.response_text(response), headers=dict(response.headers))

    try:
        max_identities = max(1, min(int(request_cfg.get("max_identities", len(ctx.identities)) or 1), 2))
    except (TypeError, ValueError):
        max_identities = min(len(ctx.identities), 2)
    selected_identities = ctx.identities[:max_identities]
    responses: dict[str, ResponseSnapshot] = {}
    stdout_lines = [f"authz probe {url} identities={[i.name for i in selected_identities]}+anonymous"]
    for identity in selected_identities:
        snap = replay(identity)
        if snap is not None:
            responses[identity.name] = snap
            stdout_lines.append(f"{identity.name}: {snap.status} ({snap.length}b)")
    anon_snap = replay(None)
    if anon_snap is not None:
        responses[ANONYMOUS] = anon_snap
        stdout_lines.append(f"{ANONYMOUS}: {anon_snap.status} ({anon_snap.length}b)")

    spa_fallback = any(is_probable_spa_document(snapshot) for snapshot in responses.values())
    findings = [] if spa_fallback else authz_scorer.score_access(
        responses, has_id_param=has_id_param, missing_auth_eligible=missing_auth_eligible
    )
    if spa_fallback:
        stdout_lines.append("classification skipped: probable SPA document fallback")
    stdout_lines.append(f"findings: {[f['vuln_class'] for f in findings]}")
    observations = ctx.diff_findings_to_observations(findings)
    return {
        "observations": observations,
        "stdout": "\n".join(stdout_lines),
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
        "poc_evidence": {
            "identities": {
                name: {
                    "status": snapshot.status,
                    "length": snapshot.length,
                    "body_sha256": hashlib.sha256(snapshot.body.encode("utf-8", errors="replace")).hexdigest(),
                    "canonical_sha256": canonical_body(
                        snapshot.body,
                        snapshot.headers.get("Content-Type", snapshot.headers.get("content-type", "")),
                    ).sha256,
                }
                for name, snapshot in responses.items()
            },
            "finding_classes": [finding["vuln_class"] for finding in findings],
            "structural_proofs": [finding["proof"] for finding in findings if isinstance(finding.get("proof"), dict)],
        },
    }
