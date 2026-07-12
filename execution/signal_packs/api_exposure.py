"""API object-exposure signals.

Detects JSON API responses that leak privileged/confidential records by id, e.g. a listing
endpoint that returns documents marked ``classification=confidential`` or ``role=admin``,
which usually implies a directly reachable ``/doc/<id>`` object.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin


def json_exposure_hints(response_url: str, content_type: str, body: str) -> list[dict[str, Any]]:
    if "json" not in (content_type or "").lower():
        return []
    try:
        payload = json.loads(body or "")
    except Exception:
        return []

    records = payload if isinstance(payload, list) else [payload]
    hints: list[dict[str, Any]] = []
    for record in records[:100]:
        if not isinstance(record, dict):
            continue
        doc_id = record.get("id") or record.get("doc_id") or record.get("document_id")
        classification = str(record.get("classification", "") or record.get("role", "") or "").lower()
        title = str(record.get("title", "") or record.get("name", "") or "").lower()
        if doc_id is None:
            continue
        if any(token in classification for token in ("confidential", "secret", "admin", "private")) or any(
            token in title for token in ("confidential", "secret", "flag", "restricted")
        ):
            hints.append({"type": "exposure", "value": f"privileged_document_id:{doc_id}", "confidence": 0.92})
            hints.append({"type": "endpoint", "value": urljoin(response_url, f"/doc/{doc_id}"), "confidence": 0.86})
    return hints
