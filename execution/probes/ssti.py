"""Server-Side Template Injection probe."""

from __future__ import annotations

import secrets
from typing import Any

import requests

from sage.core import ssti_scorer
from sage.execution.probes.base import ProbeContext, declined, register


@register("ssti_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Inject arithmetic in each common template syntax and confirm SSTI if the response
    contains the computed product (evaluated), not the raw expression (reflected). Unique
    operands keep it false-positive-free.

    params: ``param``, ``location`` (query|data), ``method``.
    """
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    method = str(request_cfg.get("method", "GET")).upper()
    param = str(request_cfg.get("param", "") or "")
    location = str(request_cfg.get("location", "query")).lower()
    url = ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)
    if not param:
        return declined("ssti_probe", "no param", stdout="ssti probe skipped: no param",
                        needed=("param",), supplied=request_cfg)
    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial

    if location == "query":
        url = ctx.without_query_fields(url, {param})
    session = ctx.session(url)
    a, b = secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
    try:
        max_payloads = max(1, min(int(request_cfg.get("max_payloads", 8) or 8), 8))
    except (TypeError, ValueError):
        max_payloads = 8
    findings: list[dict[str, Any]] = []
    proof: dict[str, Any] = {}
    stdout_lines = [f"ssti probe {url} param={param!r} operands={a}*{b}"]
    for payload, product in ssti_scorer.ssti_payloads(a, b)[:max_payloads]:
        params: dict[str, Any] = {}
        data: Any = None
        if location == "data":
            data = {param: payload}
        else:
            params = {param: payload}
        try:
            resp, denial = ctx.request_with_scope(
                session, method=method, url=url, params=params, data=data, json_body=None,
                headers={}, timeout=timeout, allow_redirects=True, allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            continue
        if denial is not None and "stderr" in denial:
            return denial
        if resp is None:
            continue
        finding = ssti_scorer.ssti_signal(ctx.response_text(resp), payload, product)
        if finding:
            findings.append(finding)
            proof = {"payload": payload, "computed_product": product, "status": resp.status_code}
            stdout_lines.append(f"ssti: {payload!r} evaluated -> {product}")
            break

    observations = ctx.diff_findings_to_observations(findings)
    return {
        "observations": observations,
        "stdout": "\n".join(stdout_lines),
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
        "poc_evidence": proof,
    }
