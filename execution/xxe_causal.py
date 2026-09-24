"""Created: 2026-09-24 18:22 KST.

Purpose: Confirm a flag-bearing file XXE with baseline and missing-file controls.
Inputs: One XML request/response and a scoped callback that sends two control bodies.
Outputs: A confirmed XXE observation only when the positive secret is absent from both controls.
Dependencies: Python standard library; HTTP scope and request budgets stay with the caller.
"""

from __future__ import annotations

from hashlib import sha256
import re
import secrets
from typing import Callable, Any


_ENTITY = re.compile(
    r'<!DOCTYPE\s+[^\[]+\[\s*<!ENTITY\s+([A-Za-z_][\w.-]*)\s+SYSTEM\s+(["\'])(file://[^"\']+)\2\s*>\s*\]\s*>',
    re.IGNORECASE,
)
_FLAG = re.compile(r"\b(?:flag|dh|dreamhack)\{[^}\s]{1,240}\}", re.IGNORECASE)


def confirm_file_entity(
    xml: str,
    positive: Any,
    send_control: Callable[[str], Any | None],
) -> dict[str, Any] | None:
    """Return evidence only when two same-session controls refute ordinary reflection."""
    if len(xml) > 16_384:
        return None
    entity = _ENTITY.search(xml)
    positive_text = str(getattr(positive, "text", "") or "")
    secret = _FLAG.search(positive_text)
    if entity is None or secret is None or secret.group(0) in xml:
        return None
    name, _, file_url = entity.groups()
    reference = f"&{name};"
    if reference not in xml[entity.end():]:
        return None
    baseline_xml = xml.replace(entity.group(0), "", 1).replace(reference, "SAGE_XML_BASELINE", 1)
    missing_xml = xml.replace(file_url, f"file:///__sage_missing_{secrets.token_hex(8)}", 1)
    baseline = send_control(baseline_xml)
    missing = send_control(missing_xml)
    if baseline is None or missing is None:
        return None
    if any(secret.group(0) in str(getattr(response, "text", "") or "") for response in (baseline, missing)):
        return None

    responses = (baseline, positive, missing)
    return {
        "type": "diff_finding",
        "value": "XXE",
        "status": "confirmed",
        "confidence": 0.95,
        "rationale": "The file-entity request disclosed a challenge secret; the literal baseline and missing-file entity controls did not.",
        "signals": ["file_entity_secret_only_in_positive", "baseline_and_negative_controls"],
        "proof": {
            "statuses": [int(response.status_code) for response in responses],
            "body_bytes": [len(str(response.text).encode("utf-8")) for response in responses],
            "body_sha256": [sha256(str(response.text).encode("utf-8")).hexdigest() for response in responses],
        },
    }
