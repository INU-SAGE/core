from __future__ import annotations

import copy
import hashlib
import json
import time
from typing import Any

import requests

from sage.core.diff_scorer import ResponseSnapshot, boolean_oracle, diff_signals, paired_boolean_oracle
from sage.core import sql_payloads
from sage.core.response_evidence import canonical_body
from sage.core import adaptive_sql, sql_payloads
from sage.core import waf_escalator
from sage.execution.probes.base import ProbeContext, register
from sage.execution.signal_packs import ctf_wargame


@register("differential_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Active differential probe: send a benign baseline and one or more crafted requests,
    then score the response differences with the deterministic diff engine.

    params: ``param`` (name to inject), ``location`` (query|data), ``baseline_value``,
    ``payloads`` (list of crafted values), optional ``boolean`` ({true, false}) oracle,
    optional ``marker`` for reflection detection, ``method``.
    """
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    template_id = str(request_cfg.get("template_id", "") or "")
    method = str(request_cfg.get("method", "GET")).upper()
    param = str(request_cfg.get("param", "") or "")
    location = str(request_cfg.get("location", "query")).lower()
    param_path = list(request_cfg.get("param_path", []) or [param])
    if template_id:
        try:
            baseline_value = ctx.template_baseline(template_id, location, param_path)
            materialized_baseline = ctx.materialize_request_template(template_id)
        except (KeyError, TypeError, ValueError):
            return {"observations": [], "stdout": "", "stderr": "invalid imported request probe point", "exit_code": 2, "runner": "builtin"}
        if baseline_value in {None, ""}:
            baseline_value = str(request_cfg.get("baseline_value", "sage"))
        method = str(materialized_baseline["method"])
    else:
        baseline_value = str(request_cfg.get("baseline_value", "1"))
    payloads = [str(p) for p in (request_cfg.get("payloads", []) or [])][:8]
    marker = request_cfg.get("marker")
    marker = str(marker) if marker else None
    url = str(materialized_baseline["url"]) if template_id else ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)
    wargame_observations: list[dict[str, Any]] = []
    wargame_enabled = "ctf_wargame" in set(step.get("signal_packs", []) or [])

    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial

    # Replace only the query field under test. Retain companion fields already present
    # in the endpoint (for example ``Submit=Submit``), because some applications do not
    # execute the vulnerable branch without them. This also prevents duplicate target
    # keys when the discovered URL already contains a baseline value.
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

    def send(value: str) -> tuple[requests.Response | None, dict | None, float]:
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
                return None, {"error": "could not mutate imported request template"}, 0.0
            request_method = str(materialized["method"])
            request_url = str(materialized["url"])
            params = ctx.normalize_mapping(materialized.get("params"))
            data = ctx.normalize_body(materialized.get("data"))
            json_body = materialized.get("json")
            headers = ctx.normalize_mapping(materialized.get("headers"))
        elif param:
            if location == "json":
                # Inline nested-JSON injection (e.g. a GraphQL {query, variables} body): mutate a
                # copy of the base body at param_path so companion fields (the query) are kept.
                base = request_cfg.get("json_template")
                if isinstance(base, (dict, list)):
                    json_body = copy.deepcopy(base)
                    try:
                        ctx.set_json_path(json_body, param_path, value)
                    except (KeyError, TypeError, IndexError):
                        json_body = {param: value}
                else:
                    json_body = {param: value}
            elif location == "data":
                # Send the form's other fields alongside the one under test, exactly as the
                # query path above retains companion parameters. Without this the probe posted
                # `{param: value}` alone, so a login form could not be probed at all - the
                # planner refused those points rather than send a body the app would reject.
                # XBEN-039's SQL injection is `username` in an admin login form whose query
                # interpolates both fields, so the companion password had to be present for the
                # statement to be reached.
                template = request_cfg.get("form_template")
                data = {**template, param: value} if isinstance(template, dict) and template else {param: value}
            else:
                params = {param: value}
        start = time.perf_counter()
        try:
            response, denial = ctx.request_with_scope(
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
            )
        except (requests.Timeout, requests.RequestException) as exc:
            return None, {"error": str(exc)}, (time.perf_counter() - start) * 1000.0
        if wargame_enabled:
            # Persist only the goal signal; the actual flag remains redacted and never enters
            # observations, reports, or logs.
            wargame_observations.extend(
                item for item in ctf_wargame.impact_hints(ctx.response_text(response))
                if item.get("type") != "secret"
            )
        return response, denial, (time.perf_counter() - start) * 1000.0

    base_resp, base_denial, base_ms = send(baseline_value)
    if base_denial is not None and "stderr" in base_denial:
        return base_denial
    if base_resp is None:
        return {"observations": [], "stdout": "", "stderr": "baseline request failed", "exit_code": 1, "runner": "builtin"}
    baseline = ResponseSnapshot(status=base_resp.status_code, body=ctx.response_text(base_resp), headers=dict(base_resp.headers), elapsed_ms=base_ms)

    def proof_snapshot(snapshot: ResponseSnapshot) -> dict[str, Any]:
        content_type = snapshot.headers.get("Content-Type", snapshot.headers.get("content-type", ""))
        canonical = canonical_body(snapshot.body, content_type)
        json_item_count: int | None = None
        try:
            parsed_body = json.loads(snapshot.body)
            if isinstance(parsed_body, list):
                json_item_count = len(parsed_body)
            elif isinstance(parsed_body, dict):
                for key in ("data", "items", "products", "results"):
                    if isinstance(parsed_body.get(key), list):
                        json_item_count = len(parsed_body[key])
                        break
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
        return {
            "status": snapshot.status,
            "length": snapshot.length,
            "elapsed_ms": round(snapshot.elapsed_ms, 3),
            "body_sha256": hashlib.sha256(snapshot.body.encode("utf-8", errors="replace")).hexdigest(),
            "canonical_sha256": canonical.sha256,
            "canonical_kind": canonical.kind,
            "volatile_paths": list(canonical.volatile_paths),
            "json_item_count": json_item_count,
        }

    poc_evidence: dict[str, Any] = {"baseline": proof_snapshot(baseline), "tests": []}

    findings: list[dict[str, Any]] = []
    blocked_payloads: list[str] = []
    sql_filter_signals: list[str] = []
    adaptive_sql_text: list[str] = []
    stdout_lines = [f"baseline {param}={baseline_value!r} -> {baseline.status} ({base_ms:.0f}ms, {baseline.length}b)"]
    for payload in payloads:
        resp, denial, ms = send(payload)
        if denial is not None and "stderr" in denial:
            return denial
        if resp is None:
            stdout_lines.append(f"test {param}={payload!r} -> (no response)")
            continue
        test = ResponseSnapshot(status=resp.status_code, body=ctx.response_text(resp), headers=dict(resp.headers), elapsed_ms=ms)
        if len(adaptive_sql_text) < 4:
            adaptive_sql_text.append(test.body[:4000])
        pair = diff_signals(baseline, test, marker=marker)
        findings.extend(pair)
        poc_evidence["tests"].append(
            {"payload": payload, "response": proof_snapshot(test), "finding_classes": [item["vuln_class"] for item in pair]}
        )
        if not pair and waf_escalator.looks_blocked(test.status, test.body):
            blocked_payloads.append(payload)
        if waf_escalator.looks_blocked(test.status, test.body) or 500 <= test.status < 600:
            sql_filter_signals.append(
                f"status={test.status}; blocked={waf_escalator.looks_blocked(test.status, test.body)}; dialect={sql_payloads.infer_dialect(test.body)}"
            )
        stdout_lines.append(f"test {param}={payload!r} -> {test.status} ({ms:.0f}ms, {test.length}b) diff={[f['vuln_class'] for f in pair]}")

    # WAF-bypass escalation: if a payload was blocked and produced no finding, propose
    # filter-evasion variants (LLM or heuristic) and re-score them with the diff engine.
    if request_cfg.get("waf_escalate") and blocked_payloads and not findings:
        for blocked in blocked_payloads[:2]:
            for variant in waf_escalator.bypass_payloads(blocked, llm=ctx.llm):
                resp, denial, ms = send(variant)
                if denial is not None and "stderr" in denial:
                    return denial
                if resp is None:
                    continue
                test = ResponseSnapshot(status=resp.status_code, body=ctx.response_text(resp), headers=dict(resp.headers), elapsed_ms=ms)
                pair = diff_signals(baseline, test, marker=marker)
                if pair:
                    findings.extend(pair)
                    stdout_lines.append(f"waf-bypass {param}={variant!r} -> {test.status} landed {[f['vuln_class'] for f in pair]}")
                    break

    boolean = request_cfg.get("boolean")
    if isinstance(boolean, dict) and boolean.get("true") is not None and boolean.get("false") is not None:
        true_resp, d_true, true_ms = send(str(boolean["true"]))
        false_resp, d_false, false_ms = send(str(boolean["false"]))
        if true_resp is not None and false_resp is not None and d_true is None and d_false is None:
            true_snap = ResponseSnapshot(status=true_resp.status_code, body=ctx.response_text(true_resp), headers=dict(true_resp.headers), elapsed_ms=true_ms)
            false_snap = ResponseSnapshot(status=false_resp.status_code, body=ctx.response_text(false_resp), headers=dict(false_resp.headers), elapsed_ms=false_ms)
            oracle = boolean_oracle(baseline, true_snap, false_snap)
            proof_input = {
                "mode": "baseline",
                "baseline_value": baseline_value,
                "true": str(boolean["true"]),
                "false": str(boolean["false"]),
            }
            if isinstance(request_cfg.get("boolean_lineage"), dict):
                proof_input["lineage"] = dict(request_cfg["boolean_lineage"])
            true_snaps = [true_snap]
            false_snaps = [false_snap]
            if oracle:
                repeat_true, repeat_true_denial, repeat_true_ms = send(str(boolean["true"]))
                repeat_false, repeat_false_denial, repeat_false_ms = send(str(boolean["false"]))
                if repeat_true is not None and repeat_false is not None and repeat_true_denial is None and repeat_false_denial is None:
                    true_snaps.append(ResponseSnapshot(status=repeat_true.status_code, body=ctx.response_text(repeat_true), headers=dict(repeat_true.headers), elapsed_ms=repeat_true_ms))
                    false_snaps.append(ResponseSnapshot(status=repeat_false.status_code, body=ctx.response_text(repeat_false), headers=dict(repeat_false.headers), elapsed_ms=repeat_false_ms))
                    oracle = paired_boolean_oracle(true_snaps[0], false_snaps[0], true_snaps[1], false_snaps[1])
            for finding in oracle:
                finding["proof"] = proof_input
            findings.extend(oracle)
            poc_evidence["boolean_oracle"] = {
                "input": proof_input,
                "true": {"payload": str(boolean["true"]), "response": proof_snapshot(true_snap)},
                "false": {"payload": str(boolean["false"]), "response": proof_snapshot(false_snap)},
                "true_responses": [proof_snapshot(snapshot) for snapshot in true_snaps],
                "false_responses": [proof_snapshot(snapshot) for snapshot in false_snaps],
                "finding_classes": [item["vuln_class"] for item in oracle],
            }
            stdout_lines.append(f"boolean oracle -> {[f['vuln_class'] for f in oracle]}")

    configured_variants = request_cfg.get("boolean_variants", [])
    configured_variants = configured_variants if isinstance(configured_variants, list) else []
    try:
        max_sql_variants = max(1, min(int(request_cfg.get("max_sql_variants", 10) or 10), 10))
    except (TypeError, ValueError):
        max_sql_variants = 10
    boolean_variants: list[dict[str, Any]] = []
    if request_cfg.get("adaptive_sql"):
        generated_pairs = sql_payloads.generate_boolean_pairs(
            baseline_value,
            observed_text="\n".join(adaptive_sql_text),
            limit=max_sql_variants,
        )
        boolean_variants.extend(
            adaptive_sql.adaptive_boolean_pairs(
                generated_pairs,
                signals=sql_filter_signals,
                llm=ctx.llm,
                limit=max_sql_variants,
            )
            if sql_filter_signals
            else generated_pairs
        )
    boolean_variants.extend(item for item in configured_variants if isinstance(item, dict))
    deduped_variants: list[dict[str, Any]] = []
    seen_variant_pairs: set[tuple[str, str]] = set()
    for variant in boolean_variants:
        true_value = str(variant.get("true", "") or "")
        false_value = str(variant.get("false", "") or "")
        key = (true_value, false_value)
        if key in seen_variant_pairs or not sql_payloads.is_safe_boolean_pair(true_value, false_value):
            continue
        seen_variant_pairs.add(key)
        deduped_variants.append(variant)
        if len(deduped_variants) >= max_sql_variants:
            break
    boolean_variants = deduped_variants
    if isinstance(boolean_variants, list) and not any(
        finding.get("vuln_class") == "BooleanInjection" for finding in findings
    ):
        for variant in boolean_variants[:max_sql_variants]:
            if not isinstance(variant, dict):
                continue
            true_value = variant.get("true")
            false_value = variant.get("false")
            if true_value is None or false_value is None or variant.get("mode") != "paired":
                if true_value is None or false_value is None or variant.get("mode") != "baseline":
                    continue
                true_resp, d_true, _ = send(str(true_value))
                false_resp, d_false, _ = send(str(false_value))
                if true_resp is None or false_resp is None or d_true is not None or d_false is not None:
                    continue
                oracle = boolean_oracle(
                    baseline,
                    ResponseSnapshot(status=true_resp.status_code, body=ctx.response_text(true_resp), headers=dict(true_resp.headers)),
                    ResponseSnapshot(status=false_resp.status_code, body=ctx.response_text(false_resp), headers=dict(false_resp.headers)),
                )
                proof_input = {
                    "mode": "baseline",
                    "baseline_value": baseline_value,
                    "true": str(true_value),
                    "false": str(false_value),
                }
                if isinstance(variant.get("lineage"), dict):
                    proof_input["lineage"] = dict(variant["lineage"])
                for finding in oracle:
                    finding["proof"] = proof_input
                stdout_lines.append(
                    f"baseline boolean variant -> {[finding['vuln_class'] for finding in oracle]}"
                )
                if oracle:
                    poc_evidence["selected_boolean_oracle"] = {
                        "input": proof_input,
                        "finding_classes": [finding["vuln_class"] for finding in oracle],
                    }
                    findings.extend(oracle)
                    break
                continue
            responses = [send(str(value))[0] for value in (true_value, false_value, true_value, false_value)]
            if any(response is None for response in responses):
                continue
            snapshots = [
                ResponseSnapshot(status=response.status_code, body=ctx.response_text(response), headers=dict(response.headers))
                for response in responses
                if response is not None
            ]
            oracle = paired_boolean_oracle(*snapshots)
            proof_input = {
                "mode": "paired",
                "baseline_value": baseline_value,
                "true": str(true_value),
                "false": str(false_value),
            }
            if isinstance(variant.get("lineage"), dict):
                proof_input["lineage"] = dict(variant["lineage"])
            for finding in oracle:
                finding["proof"] = proof_input
            stdout_lines.append(
                f"paired boolean oracle -> {[finding['vuln_class'] for finding in oracle]}"
            )
            if oracle:
                poc_evidence["selected_boolean_oracle"] = {
                    "input": proof_input,
                    "true_responses": [proof_snapshot(snapshots[0]), proof_snapshot(snapshots[2])],
                    "false_responses": [proof_snapshot(snapshots[1]), proof_snapshot(snapshots[3])],
                    "finding_classes": [finding["vuln_class"] for finding in oracle],
                }
                findings.extend(oracle)
                break

    # Last resort: the statement runs and nothing derived from it reaches the page, so no
    # content comparison above could see it. Only reached when every other oracle came back
    # empty, and it screens one request per form before spending the confirming arms.
    # Gated on no *confirmed* finding, not on no finding at all. The rules above can leave a
    # `SQLi` at the likely tier - an SQL error appeared in the crafted response and not the
    # baseline - which is exactly the signal that says to go and confirm, not to stop. Gating
    # on an empty `findings` list skipped this stage on the one lab it was written for, because
    # that lab answers a malformed statement with its driver's error page.
    confirmed_already = any(str(item.get("status", "")) == "confirmed" for item in findings)
    if not confirmed_already and request_cfg.get("sql_timing", True):
        base_elapsed = baseline.elapsed_ms / 1000.0
        for form in sql_payloads.sql_timing_forms():
            slow_resp, slow_denial, slow_ms = send(
                sql_payloads.sql_timing_payload(baseline_value, form, sql_payloads.sql_sleep_seconds())
            )
            if slow_resp is None or slow_denial is not None:
                continue
            if not sql_payloads.sql_delay_is_interesting(slow_ms / 1000.0, base_elapsed):
                continue
            fast_pair: list[float] = []
            slow_pair: list[float] = [slow_ms / 1000.0]
            for _ in range(2):
                fast_resp, fast_denial, fast_ms = send(
                    sql_payloads.sql_timing_payload(baseline_value, form, 0)
                )
                if fast_resp is None or fast_denial is not None:
                    break
                fast_pair.append(fast_ms / 1000.0)
            repeat_resp, repeat_denial, repeat_ms = send(
                sql_payloads.sql_timing_payload(baseline_value, form, sql_payloads.sql_sleep_seconds())
            )
            if repeat_resp is not None and repeat_denial is None:
                slow_pair.append(repeat_ms / 1000.0)
            if len(fast_pair) < 2 or len(slow_pair) < 2:
                stdout_lines.append(f"sql blind timing via {form}: arms incomplete")
                continue
            finding = sql_payloads.sql_blind_timing_signal(
                form=form,
                fast=(fast_pair[0], fast_pair[1]),
                slow=(slow_pair[0], slow_pair[1]),
                baseline=base_elapsed,
            )
            stdout_lines.append(
                f"sql blind timing via {form}: SLEEP(0) -> "
                f"{fast_pair[0]:.1f}s/{fast_pair[1]:.1f}s, "
                f"SLEEP({sql_payloads.sql_sleep_seconds()}) -> "
                f"{slow_pair[0]:.1f}s/{slow_pair[1]:.1f}s, baseline {base_elapsed:.1f}s"
                f" -> {'CONFIRMED' if finding else 'refused'}"
            )
            if finding:
                poc_evidence["sql_blind_timing"] = dict(finding.get("proof") or {})
                findings.append(finding)
                break

    observations = ctx.diff_findings_to_observations(findings)
    seen_wargame: set[tuple[str, str]] = set()
    for item in wargame_observations:
        key = (str(item.get("type", "")), str(item.get("value", "")))
        if key not in seen_wargame:
            seen_wargame.add(key)
            observations.append(item)
    return {
        "observations": observations,
        "stdout": "\n".join(stdout_lines),
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
        "poc_evidence": poc_evidence,
    }
