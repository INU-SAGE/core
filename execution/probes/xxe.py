"""XML external entity probe driven by the body shape the application itself posts.

Two bounded stages against one XML endpoint: declared-entity expansion with minted markers,
then external ``file://`` resolution judged by an existing-versus-missing differential. No
secret is read and no out-of-band collaborator is needed, so an XML parser that returns
nothing sensitive can still be confirmed.
"""

from __future__ import annotations

from typing import Any

import requests

from sage.core import xxe_scorer as scorer
from sage.execution.probes.base import ProbeContext, register


@register("xxe_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Confirm entity expansion, then external entity resolution, on an XML endpoint.

    params: ``url``, ``xml_template`` (the body the app posts), ``method``, ``content_type``.
    """
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    method = str(request_cfg.get("method", "POST")).upper()
    xml_template = str(request_cfg.get("xml_template", "") or "")
    content_type = str(request_cfg.get("content_type", "") or "application/xml")
    url = ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)
    if not xml_template.strip():
        return {
            "observations": [], "stdout": "xxe probe skipped: no observed xml body",
            "stderr": "", "exit_code": 0, "runner": "builtin",
        }
    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial
    session = ctx.session(url)
    headers = {"Content-Type": content_type}
    stdout_lines = [f"xxe probe {url} ({len(xml_template)} byte observed body)"]
    findings: list[dict[str, Any]] = []
    proof: dict[str, Any] = {}

    def send(body: str | None) -> str | None:
        if body is None:
            return None
        try:
            response, scope_denial = ctx.request_with_scope(
                session, method=method, url=url, params={}, data=body, json_body=None,
                headers=headers, timeout=timeout, allow_redirects=False, allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            return None
        if scope_denial is not None or response is None:
            return None
        return ctx.response_text(response)

    # Stage 1 - is the DTD processed at all?
    marker_a, marker_b = scorer.mint_marker(), scorer.mint_marker()
    body_a = send(scorer.internal_entity_body(xml_template, marker_a))
    body_b = send(scorer.internal_entity_body(xml_template, marker_b))
    undeclared = send(scorer.undeclared_entity_body(xml_template))
    if body_a is not None and body_b is not None and undeclared is not None:
        finding = scorer.expansion_signal((marker_a, body_a), (marker_b, body_b), undeclared)
        if finding:
            findings.append(finding)
            proof = {"stage": "entity_expansion"}
            stdout_lines.append("entity expansion: two minted entities each expanded in place")

    # Stage 2 - does it dereference an external file URI? Worth asking even when expansion
    # could not be observed, since a parser may resolve entities without echoing them. Each
    # candidate path is tried until one answers, so a Linux-only path cannot turn "could not
    # be asked" into "not vulnerable".
    missing_uri = scorer.missing_file_uri()
    for existing_uri in scorer.EXISTING_FILE_URIS:
        existing = (
            send(scorer.external_entity_body(xml_template, existing_uri)),
            send(scorer.external_entity_body(xml_template, existing_uri)),
        )
        missing = (
            send(scorer.external_entity_body(xml_template, missing_uri)),
            send(scorer.external_entity_body(xml_template, missing_uri)),
        )
        if not all(body is not None for body in existing + missing):
            continue
        finding = scorer.external_resolution_signal(
            (existing[0], existing[1]), (missing[0], missing[1]), existing_uri, missing_uri
        )
        if finding is None:
            continue
        findings.append(finding)
        proof = {
            "stage": "external_resolution",
            "existing_file_uri": existing_uri,
            "missing_file_uri": missing_uri,
            "existing_body_bytes": len(existing[0].encode("utf-8")),
            "missing_body_bytes": len(missing[0].encode("utf-8")),
        }
        stdout_lines.append(
            f"external entity: {existing_uri} vs a missing path produced a stable difference"
        )
        break

    return {
        "observations": ctx.diff_findings_to_observations(findings),
        "stdout": "\n".join(stdout_lines),
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
        "poc_evidence": proof,
    }
