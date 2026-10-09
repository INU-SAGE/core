"""Command injection and command-line argument injection probe.

Runs three bounded stages against one injection point, stopping at the first confirmation:
metacharacter execution, then — when metacharacters are filtered — argument injection via
the callee's own usage output, then execution through whatever option that usage says runs a
caller-supplied command. Every payload is side-effect-free: ``echo`` of a minted marker,
``/bin/true`` and ``/bin/false``.
"""

from __future__ import annotations

from typing import Any

import requests

from sage.core import command_injection_scorer as scorer
from sage.execution.probes.base import ProbeContext, register

# Option-shaped values that make a command-line parser describe itself.
_ARGUMENT_PROBES = ("-h", "--help")


@register("command_injection_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Confirm command execution, or argument injection into an unquoted command line.

    params: ``param``, ``location`` (query|data|json), ``method``, ``baseline_value``.
    """
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    method = str(request_cfg.get("method", "GET")).upper()
    param = str(request_cfg.get("param", "") or "")
    location = str(request_cfg.get("location", "query")).lower()
    baseline_value = str(request_cfg.get("baseline_value", "") or "1")
    url = ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)
    if not param:
        return {
            "observations": [], "stdout": "command injection probe skipped: no param",
            "stderr": "", "exit_code": 0, "runner": "builtin",
        }
    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial
    if location == "query":
        url = ctx.without_query_fields(url, {param})
    session = ctx.session(url)

    json_template = request_cfg.get("json_template")
    stdout_lines = [f"command injection probe {url} param={param!r} location={location}"]
    findings: list[dict[str, Any]] = []
    proof: dict[str, Any] = {}

    def send(value: str) -> str | None:
        """Send *value* at the injection point and return the response body."""
        params: dict[str, Any] = {}
        data: Any = None
        json_body: Any = None
        if location == "json":
            if isinstance(json_template, (dict, list)):
                import copy

                json_body = copy.deepcopy(json_template)
                try:
                    ctx.set_json_path(json_body, [param], value)
                except (KeyError, TypeError, IndexError):
                    json_body = {param: value}
            else:
                json_body = {param: value}
        elif location == "data":
            data = {param: value}
        else:
            params = {param: value}
        try:
            response, scope_denial = ctx.request_with_scope(
                session, method=method, url=url, params=params, data=data,
                json_body=json_body, headers={}, timeout=timeout,
                allow_redirects=True, allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            return None
        if scope_denial is not None or response is None:
            return None
        return ctx.response_text(response)

    baseline_body = send(baseline_value)
    if baseline_body is None:
        return {
            "observations": [], "stdout": "\n".join(stdout_lines + ["baseline request failed"]),
            "stderr": "", "exit_code": 0, "runner": "builtin",
        }

    # Stage 1 - metacharacter execution.
    marker = scorer.mint_marker()
    filtered = 0
    payloads = scorer.metachar_payloads(baseline_value, marker)
    for payload in payloads:
        body = send(payload)
        if body is None:
            continue
        finding = scorer.execution_output_signal(body, payload, marker)
        if finding:
            findings.append(finding)
            proof = {"stage": "metacharacter", "payload": payload, "marker": marker}
            stdout_lines.append(f"command execution: {payload!r} echoed the minted marker")
            break
        if body != baseline_body and marker not in body:
            filtered += 1
    if not findings and filtered:
        stdout_lines.append(
            f"metacharacter payloads rejected or neutralised ({filtered}/{len(payloads)}); "
            "trying argument injection"
        )

    # Stage 2 - argument injection: the value may still reach the command line as an option.
    usage_text = ""
    if not findings:
        for probe_value in _ARGUMENT_PROBES:
            body = send(probe_value)
            if body is None:
                continue
            finding = scorer.interface_disclosure_signal(body, baseline_body, probe_value)
            if finding:
                findings.append(finding)
                usage_text = body
                proof = {"stage": "argument", "payload": probe_value}
                stdout_lines.append(
                    f"argument injection: {probe_value!r} disclosed the callee's interface"
                )
                break

    # Stage 3 - execution through an option the disclosed usage says runs a command.
    if usage_text:
        # The pair below differs in bytes as well as in exit status, so first check that this
        # endpoint does not answer from the input alone - otherwise a hashed or echoed value
        # yields a stable difference with nothing executed.
        prefixes = scorer.exec_option_candidates(usage_text)
        if prefixes and scorer.input_dependent(
            send(f"{prefixes[0]} {scorer.NO_OP_CONTROL[0]}"),
            send(f"{prefixes[0]} {scorer.NO_OP_CONTROL[1]}"),
        ):
            stdout_lines.append(
                "response varies with the input alone: execution-pair test skipped"
            )
            prefixes = []
        for prefix in prefixes:
            for true_cmd, false_cmd in scorer.EXECUTION_PAIR:
                bodies = [send(f"{prefix} {command}") for command in (true_cmd, true_cmd, false_cmd, false_cmd)]
                if any(body is None for body in bodies):
                    continue
                finding = scorer.execution_pair_signal(
                    prefix, (bodies[0], bodies[1]), (bodies[2], bodies[3])
                )
                if finding:
                    findings.append(finding)
                    proof = {
                        "stage": "execution_pair",
                        "option_prefix": prefix,
                        "true_command": true_cmd,
                        "false_command": false_cmd,
                    }
                    stdout_lines.append(
                        f"command execution: {prefix!r} ran {true_cmd}/{false_cmd} with a "
                        "stable, repeatable difference"
                    )
                    break
            if any(finding.get("vuln_class") == "RCE" for finding in findings):
                break

    return {
        "observations": ctx.diff_findings_to_observations(findings),
        "stdout": "\n".join(stdout_lines),
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
        "poc_evidence": proof,
    }
