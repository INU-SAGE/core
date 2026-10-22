from __future__ import annotations

import json
import secrets
from typing import Any

import requests

from sage.core.oob_payloads import family_payload
from sage.execution.probes.base import ProbeContext, declined, register


@register("oob_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Out-of-band probe: inject callback URLs (SSRF/RCE/SQLi/XXE) carrying a unique token
    into a parameter and fire them at the target. No verdict is drawn from the response —
    the response is silent for blind bugs. Instead each sent token is recorded as an
    ``oob_probe`` observation; the orchestrator correlates it against listener callbacks
    at finalize to confirm the finding.

    params: ``param``, ``location`` (query|data), ``baseline_value``, ``families``
    (list of ssrf|rce|sqli|xxe). ``oob_base_url`` is injected per-step by the executor.
    """
    base_url = str(step.get("oob_base_url", "") or "").rstrip("/")
    if not base_url:
        return declined("oob_probe", "no collaborator listener",
                        stdout="oob probe skipped: no collaborator listener")

    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    template_id = str(request_cfg.get("template_id", "") or "")
    method = str(request_cfg.get("method", "GET")).upper()
    param = str(request_cfg.get("param", "") or "")
    location = str(request_cfg.get("location", "query")).lower()
    param_path = list(request_cfg.get("param_path", []) or [param])
    if template_id:
        try:
            base_value = ctx.template_baseline(template_id, location, param_path)
            materialized_baseline = ctx.materialize_request_template(template_id)
        except (KeyError, TypeError, ValueError):
            return {"observations": [], "stdout": "", "stderr": "invalid imported request OOB point", "exit_code": 2, "runner": "builtin"}
        method = str(materialized_baseline["method"])
    else:
        base_value = str(request_cfg.get("baseline_value", "1"))
    families = [str(f).lower() for f in (request_cfg.get("families", []) or [])][:4]
    url = str(materialized_baseline["url"]) if template_id else ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)

    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial
    if not template_id and param and location == "query":
        url = ctx.without_query_fields(url, {param})
    session = ctx.session(url)
    if template_id:
        refresh_denial = ctx.refresh_template_csrf(
            template_id,
            session=session,
            timeout=timeout,
            allowlist=allowlist,
        )
        if refresh_denial is not None:
            return refresh_denial

    observations: list[dict[str, Any]] = []
    stdout_lines: list[str] = [f"oob collaborator {base_url} target {url} param={param!r}"]
    for family, control in (
        (family, control)
        for family in families
        for control in ((True, False, False) if family == "rce" else (False,))
    ):
        token = secrets.token_hex(8)
        callback_url = f"{base_url}/oob/{family}{'-control' if control else ''}/{token}"
        value = callback_url if control else family_payload(family, base_value, callback_url)
        if value is None:
            continue
        params: dict[str, Any] = {}
        data: Any = None
        json_body: Any = None
        headers: dict[str, Any] = {}
        request_method = method
        request_url = url
        if template_id:
            try:
                materialized = ctx.materialize_request_template(
                    template_id,
                    location=location,
                    path=param_path,
                    value=value,
                )
            except (KeyError, TypeError, ValueError):
                continue
            request_method = str(materialized["method"])
            request_url = str(materialized["url"])
            params = ctx.normalize_mapping(materialized.get("params"))
            data = ctx.normalize_body(materialized.get("data"))
            json_body = materialized.get("json")
            headers = ctx.normalize_mapping(materialized.get("headers"))
        elif param:
            if location == "raw":
                data = value
                headers = {"Content-Type": "application/xml"}
            elif location == "json":
                json_body = {param: value}
            elif location == "data":
                data = {param: value}
            else:
                params = {param: value}
        denial = None
        response = None
        try:
            # Do NOT follow redirects: an open redirect to our callback URL would otherwise
            # make our own client hit the listener, faking an SSRF callback. Only a genuine
            # server-side fetch (real SSRF/XXE/RCE) should reach the collaborator.
            response, denial = ctx.request_with_scope(
                session,
                method=request_method,
                url=request_url,
                params=params,
                data=data,
                json_body=json_body,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
                allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException) as exc:
            # Still record the probe: a callback can arrive even if our socket errored.
            stdout_lines.append(f"{family}: send failed ({exc})")
        if denial is not None and "stderr" in denial:
            return denial
        observation = {
                "type": "oob_probe",
                "value": f"{family}:{param}",
                "token": token,
                "family": family,
                "control": control,
                "param": param,
                "callback_url": callback_url,
                "request_method": request_method,
                "request_url": request_url,
                "location": location,
                "injected_value": value,
                "response_status": getattr(response, "status_code", None),
            }
        if response is not None and getattr(response, "status_code", None) in (400, 422):
            observation["response_excerpt"] = ctx.response_text(response)[:300]
        observations.append(observation)
        stdout_lines.append(f"{family}: injected token {token} via {param}")

    return {
        "observations": observations,
        "stdout": "\n".join(stdout_lines),
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
    }
