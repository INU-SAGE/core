from __future__ import annotations

import hashlib
import json
from typing import Any

import requests

from sage.core.diff_scorer import ResponseSnapshot
from sage.core import nosqli_scorer
from sage.execution.probes.base import ProbeContext, register


@register("nosqli_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Mongo-style operator-injection probe using a three-way boolean oracle.

    ``param=value`` and ``param[$eq]=value`` must behave alike, while
    ``param[$ne]=value`` must diverge. Query/form inputs use bracket notation; JSON inputs
    use a nested operator object. The runner never treats a two-response body difference
    alone as proof because that would flag endpoints which merely reflect parameter names.
    """
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    method = str(request_cfg.get("method", "GET")).upper()
    param = str(request_cfg.get("param", "") or "")
    location = str(request_cfg.get("location", "query")).lower()
    baseline_value = str(request_cfg.get("baseline_value", "1") or "1")
    url = ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)
    if not param:
        return {"observations": [], "stdout": "nosqli probe skipped: no param", "stderr": "", "exit_code": 0, "runner": "builtin"}
    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial

    # A caller may pass an endpoint that still contains the target field. Remove only
    # that field so operator requests do not contain both a literal and nested value.
    url = ctx.without_query_fields(url, {param, f"{param}[$eq]", f"{param}[$ne]"})
    session = ctx.session(url)

    def send(operator: str | None) -> tuple[ResponseSnapshot | None, dict | None]:
        params: dict[str, Any] = {}
        data: Any = None
        json_body: dict[str, Any] | None = None
        if location == "json":
            json_body = {param: {operator: baseline_value} if operator else baseline_value}
        else:
            key = f"{param}[{operator}]" if operator else param
            if location == "data":
                data = {key: baseline_value}
            else:
                params = {key: baseline_value}
        try:
            response, request_denial = ctx.request_with_scope(
                session,
                method=method,
                url=url,
                params=params,
                data=data,
                json_body=json_body,
                headers={},
                timeout=timeout,
                allow_redirects=True,
                allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            return None, None
        if request_denial is not None:
            return None, request_denial
        if response is None:
            return None, None
        return ResponseSnapshot(status=response.status_code, body=ctx.response_text(response), headers=dict(response.headers)), None

    snapshots: dict[str, ResponseSnapshot] = {}
    for label, operator in (("baseline", None), ("eq", "$eq"), ("ne", "$ne")):
        snapshot, request_denial = send(operator)
        if request_denial is not None and "stderr" in request_denial:
            return request_denial
        if snapshot is None:
            return {
                "observations": [],
                "stdout": f"nosqli probe {url} param={param!r}: {label} request failed",
                "stderr": "NoSQLi oracle request failed",
                "exit_code": 1,
                "runner": "builtin",
            }
        snapshots[label] = snapshot

    finding = nosqli_scorer.nosqli_signal(
        snapshots["baseline"], snapshots["ne"], snapshots["eq"]
    )
    findings = [finding] if finding else []
    observations = ctx.diff_findings_to_observations(findings)
    statuses = "/".join(str(snapshots[label].status) for label in ("baseline", "eq", "ne"))
    return {
        "observations": observations,
        "stdout": f"nosqli probe {url} param={param!r} statuses baseline/eq/ne={statuses} -> {'HIT' if finding else 'no'}",
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
        "poc_evidence": {
            label: {
                "status": snapshot.status,
                "length": snapshot.length,
                "body_sha256": hashlib.sha256(snapshot.body.encode("utf-8", errors="replace")).hexdigest(),
            }
            for label, snapshot in snapshots.items()
        },
    }

_ID_PARAM_NAMES = {
    "id", "uid", "idx", "no", "num", "pid", "oid", "order", "orderid", "doc", "docid",
    "document", "documentid", "account", "accountid", "user", "userid", "file", "object",
}
