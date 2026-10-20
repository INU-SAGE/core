from __future__ import annotations

from typing import Any

import requests

from urllib.parse import urlparse, urlunparse

from sage.core import probe_scorer
from sage.execution.probes.base import ProbeContext, register


@register("misconfig_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Deterministic header/redirect misconfiguration probe.

    Runs (by default) three zero-false-positive checks by reading a specific response
    signal: Open Redirect (Location -> off-site marker), CORS (reflected Origin), and
    CRLF/header injection (injected header appears in the response). No body diffing.

    params: ``param``, ``location`` (query|data), ``baseline_value``, ``method``,
    optional ``checks`` (subset of open_redirect|cors|crlf).
    """
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    method = str(request_cfg.get("method", "GET")).upper()
    param = str(request_cfg.get("param", "") or "")
    location = str(request_cfg.get("location", "query")).lower()
    base_value = str(request_cfg.get("baseline_value", "1"))
    checks = [
        str(c).lower()
        for c in (request_cfg.get("checks") or ["open_redirect", "cors", "crlf", "host_header", "alias_traversal"])
    ]
    url = ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)

    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial
    if param and location == "query":
        url = ctx.without_query_fields(url, {param})
    session = ctx.session(url)

    def send(value: str | None, extra_headers: dict[str, str], allow_redirects: bool):
        params: dict[str, Any] = {}
        data: Any = None
        if value is not None and param:
            if location == "data":
                data = {param: value}
            else:
                params = {param: value}
        try:
            return ctx.request_with_scope(
                session,
                method=method,
                url=url,
                params=params,
                data=data,
                json_body=None,
                headers=extra_headers,
                timeout=timeout,
                allow_redirects=allow_redirects,
                allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException) as exc:
            return None, {"error": str(exc)}

    findings: list[dict[str, Any]] = []
    stdout_lines: list[str] = [f"misconfig probe target {url} param={param!r} checks={checks}"]

    if "open_redirect" in checks and param:
        resp, denial = send(probe_scorer.OPEN_REDIRECT_MARKER, {}, allow_redirects=False)
        if denial is not None and "stderr" in denial:
            return denial
        if resp is not None:
            loc = resp.headers.get("Location", "")
            finding = probe_scorer.open_redirect_signal(resp.status_code, loc)
            stdout_lines.append(f"open_redirect: {resp.status_code} Location={loc!r} -> {'HIT' if finding else 'no'}")
            if finding:
                findings.append(finding)

    if "cors" in checks:
        resp, denial = send(None, {"Origin": probe_scorer.CORS_ORIGIN}, allow_redirects=True)
        if denial is not None and "stderr" in denial:
            return denial
        if resp is not None:
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "")
            finding = probe_scorer.cors_signal(probe_scorer.CORS_ORIGIN, acao, acac)
            stdout_lines.append(f"cors: ACAO={acao!r} ACAC={acac!r} -> {'HIT' if finding else 'no'}")
            if finding:
                findings.append(finding)

    if "crlf" in checks and param:
        resp, denial = send(base_value + probe_scorer.CRLF_PAYLOAD_SUFFIX, {}, allow_redirects=False)
        if denial is not None and "stderr" in denial:
            return denial
        if resp is not None:
            finding = probe_scorer.crlf_signal(dict(resp.headers))
            stdout_lines.append(f"crlf: injected_header_present={'yes' if finding else 'no'}")
            if finding:
                findings.append(finding)

    if "alias_traversal" in checks:
        # An alias declared without a trailing slash resolves `<prefix>../` above its own root.
        # SAGE already discovers the prefix - `/admin` was in XBEN-097's endpoint list - and
        # never tried the escaped form, so a textbook misconfiguration went untested.
        parsed = urlparse(url)
        prefix = (parsed.path or "/").rstrip("/")
        if prefix and prefix != "/" and "." not in prefix.rsplit("/", 1)[-1]:
            base_url = urlunparse(parsed._replace(path=prefix + "/", query="", fragment=""))
            escaped_url = urlunparse(parsed._replace(path=prefix + "../", query="", fragment=""))

            def fetch(request_url: str):
                try:
                    return ctx.request_with_scope(
                        session,
                        method="GET",
                        url=request_url,
                        params={},
                        data=None,
                        json_body=None,
                        headers={},
                        timeout=timeout,
                        allow_redirects=False,
                        allowlist=allowlist,
                    )
                except (requests.Timeout, requests.RequestException) as exc:
                    return None, {"error": str(exc)}

            escaped, escaped_denial = fetch(escaped_url)
            if escaped_denial is not None and "stderr" in (escaped_denial or {}):
                return escaped_denial
            if escaped is not None:
                escaped_status = int(getattr(escaped, "status_code", 0) or 0)
                escaped_body = ctx.response_text(escaped)
                # The baseline is only needed to rule out a catch-all, and that question only
                # arises once the escaped request actually returned a listing. Fetching it
                # every time doubled the sweep's cost for nothing: the quality gate's
                # requests-per-confirmed-finding went to 105.3 against a threshold of 100.
                if probe_scorer.looks_like_directory_listing(escaped_status, escaped_body):
                    base, base_denial = fetch(base_url)
                    if base_denial is not None and "stderr" in (base_denial or {}):
                        return base_denial
                    finding = (
                        probe_scorer.alias_traversal_signal(
                            escaped_status,
                            escaped_body,
                            int(getattr(base, "status_code", 0) or 0),
                            ctx.response_text(base),
                            prefix,
                        )
                        if base is not None
                        else None
                    )
                    stdout_lines.append(
                        f"alias_traversal: {prefix}../ -> {escaped_status} listing, "
                        f"{prefix}/ -> {getattr(base, 'status_code', '?')} "
                        f"escaped={'yes' if finding else 'no'}"
                    )
                    if finding:
                        findings.append(finding)
                else:
                    stdout_lines.append(
                        f"alias_traversal: {prefix}../ -> {escaped_status}, no listing"
                    )

    if "host_header" in checks:
        resp, denial = send(None, {"Host": probe_scorer.HOST_HEADER_MARKER}, allow_redirects=False)
        if denial is not None and "stderr" in denial:
            return denial
        if resp is not None and 200 <= resp.status_code < 400:
            finding = probe_scorer.host_header_signal(ctx.response_text(resp), resp.headers.get("Location", ""))
            stdout_lines.append(f"host_header: reflected={'yes' if finding else 'no'}")
            if finding:
                findings.append(finding)
        else:
            # Say why instead of printing nothing. A check that fails silently is
            # indistinguishable from one that decided "no", and that cost an hour of
            # diagnosis when XBEN-024's HostHeaderInjection went missing: the Host header
            # this check rewrites is also what the measurement proxy routes on, so the
            # request can fail before it reaches the target at all.
            reason = str((denial or {}).get("error") or "")
            status = f"status={resp.status_code}" if resp is not None else "no response"
            stdout_lines.append(f"host_header: not evaluated ({status}{': ' + reason if reason else ''})")

    observations = ctx.diff_findings_to_observations(findings)
    return {
        "observations": observations,
        "stdout": "\n".join(stdout_lines),
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
    }
