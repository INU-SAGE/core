"""XML external entity probe.

The vulnerability's only precondition is that the target parses an XML body. How that body
arrives — a JS call, a plain form field, an uploaded file, an API client — is not part of the
bug, so delivery is treated as a channel here and never as the trigger.

With a body the application itself posts, the probe goes straight to the entity oracles. With
no observed body it synthesises a generic document and first asks, in two requests, whether
the endpoint answers an XML body differently from a non-XML one. Only an endpoint that does
gets entity tests, which keeps a wrong guess from being read as "not vulnerable" and spares
the request budget everywhere else.

Two bounded oracles follow: declared-entity expansion with minted markers, then external
``file://`` resolution judged by an existing-versus-missing differential. No secret is read
and no out-of-band collaborator is needed.
"""

from __future__ import annotations

from typing import Any

import requests

from sage.core import xxe_scorer as scorer
from sage.execution.probes.base import ProbeContext, register


@register("xxe_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    """Confirm entity expansion, then external entity resolution, on an XML surface.

    params: ``url``, ``method``, ``content_type``, and either ``xml_template`` (a body the
    application was observed to post) or nothing, in which case a generic document is
    synthesised and gated behind the behavioural precondition. ``field`` sends the document
    as that form field's value instead of as the whole body; ``upload_field`` sends it as that
    multipart file field.
    """
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 60))
    method = str(request_cfg.get("method", "POST")).upper()
    observed_template = str(request_cfg.get("xml_template", "") or "")
    field = str(request_cfg.get("field", "") or "")
    upload_field = str(request_cfg.get("upload_field", "") or "")
    content_type = str(request_cfg.get("content_type", "") or "application/xml")
    url = ctx.build_url(target, request_cfg)
    allowlist = ctx.scope_allowlist(step)
    denial = ctx.scope_denial(url, allowlist)
    if denial is not None:
        return denial
    session = ctx.session(url)

    xml_template = observed_template.strip() or scorer.SYNTHETIC_XML
    synthesised = not observed_template.strip()
    channel = "upload" if upload_field else ("form_field" if field else "body")
    stdout_lines = [
        f"xxe probe {url} channel={channel} "
        f"body={'synthesised' if synthesised else f'observed ({len(xml_template)} bytes)'}"
    ]
    findings: list[dict[str, Any]] = []
    proof: dict[str, Any] = {}

    def send(document: str | None) -> str | None:
        """Deliver *document* through this surface's channel and return the response body."""
        if document is None:
            return None
        data: Any = None
        headers: dict[str, str] = {}
        if upload_field:
            # The shared request helper takes no `files`, so the multipart body is assembled
            # the way form_submit already does it. Building it here rather than swallowing the
            # mismatch matters: a silently dead upload channel would read as "not vulnerable".
            prepared = requests.Request(
                method,
                url,
                files={
                    upload_field: (
                        f"sage{scorer.XML_FILE_EXTENSIONS[0]}",
                        document.encode("utf-8"),
                        "application/xml",
                    )
                },
            ).prepare()
            data = prepared.body
            headers = {"Content-Type": str(prepared.headers["Content-Type"])}
        elif field:
            data = {field: document}
        else:
            data = document
            headers = {"Content-Type": content_type}
        try:
            response, scope_denial = ctx.request_with_scope(
                session, method=method, url=url, params={}, data=data, json_body=None,
                headers=headers, timeout=timeout, allow_redirects=False, allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            return None
        if scope_denial is not None or response is None:
            return None
        return ctx.response_text(response)

    # Behavioural precondition, only when the document is a guess: does an XML parser sit on
    # this path at all? Skipped for an observed body, since the application already posts it.
    if synthesised:
        xml_seen = send(xml_template)
        non_xml_seen = send(scorer.NON_XML_BODY)
        if not scorer.xml_parser_reachable(xml_seen, non_xml_seen):
            return {
                "observations": [],
                "stdout": "\n".join(stdout_lines + ["no XML parser path: entity tests skipped"]),
                "stderr": "", "exit_code": 0, "runner": "builtin",
            }
        stdout_lines.append("XML parser path reachable: the endpoint answers XML differently")

    # Stage 1 - is the DTD processed at all?
    marker_a, marker_b = scorer.mint_marker(), scorer.mint_marker()
    body_a = send(scorer.internal_entity_body(xml_template, marker_a))
    body_b = send(scorer.internal_entity_body(xml_template, marker_b))
    undeclared = send(scorer.undeclared_entity_body(xml_template))
    # Declared but never referenced: nothing can expand, so the marker reaching the response
    # proves the endpoint echoes the document rather than parsing it.
    unreferenced = send(scorer.unreferenced_entity_body(xml_template, marker_a))
    if all(body is not None for body in (body_a, body_b, undeclared, unreferenced)):
        finding = scorer.expansion_signal(
            (marker_a, body_a), (marker_b, body_b), undeclared, unreferenced
        )
        if finding:
            findings.append(finding)
            proof = {"stage": "entity_expansion", "channel": channel}
            stdout_lines.append("entity expansion: two minted entities each expanded in place")

    # Stage 2 - does it dereference an external file URI? Worth asking even when expansion
    # could not be observed, since a parser may resolve entities without echoing them. Each
    # candidate path is tried until one answers, so a Linux-only path cannot turn "could not
    # be asked" into "not vulnerable".
    missing_uri = scorer.missing_file_uri()
    # Before comparing an existing path against a missing one, check that this endpoint does
    # not simply answer from the input bytes. Two entities that both point nowhere are
    # indistinguishable to any parser, so a difference between them is the endpoint echoing,
    # hashing or measuring what it was sent - a confound no masking can remove.
    control_uri = scorer.missing_file_uri()
    if scorer.input_dependent(
        send(scorer.external_entity_body(xml_template, missing_uri)),
        send(scorer.external_entity_body(xml_template, control_uri)),
    ):
        stdout_lines.append(
            "response varies with the input alone: external-entity test skipped"
        )
        return {
            "observations": ctx.diff_findings_to_observations(findings),
            "stdout": "\n".join(stdout_lines),
            "stderr": "", "exit_code": 0, "runner": "builtin", "poc_evidence": proof,
        }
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
            "channel": channel,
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
