"""Text/target/endpoint parsing helpers for the adaptive planner.

Small pure functions for normalizing targets, deriving instruction tags, canonicalizing
endpoints, and safely decoding JSON-ish tool output. Extracted from
``AdaptivePlannerSelfCorrection`` so the planner core stays focused on orchestration.
"""

from __future__ import annotations

import ast
import json
from typing import Any
from urllib.parse import urljoin, urlparse


def normalize_targets(target: str) -> tuple[str, str, bool]:
    is_http_target = target.startswith("http://") or target.startswith("https://")
    parsed = urlparse(target if is_http_target else f"http://{target}")
    host = parsed.hostname or target
    web_target = target if is_http_target else f"http://{target}"
    return host, web_target, is_http_target


def instruction_tags(instruction: str) -> set[str]:
    text = (instruction or "").lower()
    tags: set[str] = set()
    if any(token in text for token in ["xss", "cross site"]):
        tags.add("xss")
    if any(token in text for token in ["sql", "sqli", "blind-sqli"]):
        tags.add("sqli")
    if any(token in text for token in ["ssti", "template injection", "template-injection"]):
        tags.add("ssti")
    if any(token in text for token in ["nosql", "mongo", "operator injection"]):
        tags.add("nosqli")
    if any(token in text for token in ["ssrf", "server-side request forgery"]):
        tags.add("ssrf")
    if any(token in text for token in ["xxe", "xml external"]):
        tags.add("xxe")
    if any(token in text for token in ["rce", "command injection", "remote code execution"]):
        tags.add("rce")
    if any(token in text for token in ["redirect", "cors", "crlf", "host header", "misconfig"]):
        tags.add("misconfig")
    if any(token in text for token in ["idor", "access control", "authorization", "authz"]):
        tags.add("idor")
    # Keep the historical generic-injection behavior only when no more precise injection
    # family was named. This makes instructions such as "validate injection behavior" useful
    # without misclassifying "SSTI injection" as SQLi.
    if "injection" in text and not tags.intersection({"xss", "ssti", "nosqli", "ssrf", "xxe", "rce", "misconfig"}):
        tags.add("sqli")
    if any(token in text for token in ["graphql", "api"]):
        tags.add("api")
    if any(token in text for token in ["mcp", "model context protocol"]):
        tags.add("mcp")
        tags.add("api")
    if any(token in text for token in ["tls", "ssl", "https", "certificate"]):
        tags.add("tls")
    if any(token in text for token in ["crawl", "endpoint", "content discovery", "dir"]):
        tags.add("discovery")
    if any(token in text for token in ["browser", "render", "javascript", "js", "dom"]):
        tags.add("browser")
    if any(token in text for token in ["context-derived hypothesis", "use the local codebase as the primary guide", "authoritative", "repo-derived leads"]):
        tags.add("focused")
    if any(token in text for token in ["flag", "flag.txt", "wargame", "ctf", "dreamhack"]):
        tags.add("wargame")
    return tags


def has_explicit_port(target: str) -> bool:
    parsed = urlparse(target if target.startswith(("http://", "https://")) else f"http://{target}")
    return parsed.port is not None


def extract_endpoints(observations: list[dict]) -> list[str]:
    endpoints: list[str] = []
    for item in observations:
        if str(item.get("type", "")) != "endpoint":
            continue
        value = str(item.get("value", "")).strip()
        if not value:
            continue
        endpoints.append(value)
    deduped: list[str] = []
    seen: set[str] = set()
    for endpoint in endpoints:
        if endpoint in seen:
            continue
        seen.add(endpoint)
        deduped.append(endpoint)
    return deduped


def endpoint_sources(observations: list[dict]) -> dict[str, str]:
    """Map each discovered endpoint to the page that linked it, where the runner recorded one."""
    sources: dict[str, str] = {}
    for item in observations:
        if str(item.get("type", "")) != "endpoint":
            continue
        value = str(item.get("value", "")).strip()
        source = str(item.get("source_url", "") or "").strip()
        if value and source and value not in sources:
            sources[value] = source
    return sources


def canonical_endpoint(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if text.startswith(("http://", "https://")):
        parsed = urlparse(text)
        path = parsed.path or "/"
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        return f"{parsed.scheme}://{parsed.netloc}{path}"
    return text.rstrip("/") or text


def step_url(step: dict) -> str:
    target = str(step.get("target", "") or "")
    params = step.get("params", {}) if isinstance(step.get("params", {}), dict) else {}
    url = str(params.get("url", "") or "").strip()
    if url:
        return url
    path = str(params.get("path", "") or "").strip()
    if not path:
        return target
    if path.startswith(("http://", "https://")):
        return path
    return urljoin(target.rstrip("/") + "/", path.lstrip("/"))


def truncate_text(text: str, limit: int = 2000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit]


def safe_json_structure(raw: Any) -> Any | None:
    if isinstance(raw, (dict, list)):
        return raw
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    try:
        return ast.literal_eval(text)
    except Exception:
        return None


def browser_request_templates(observations: list[dict]) -> list[dict[str, Any]]:
    """Decode the persist-safe metadata emitted by ``BrowserTrafficRecorder``.

    The returned objects contain only opaque template ids, structure and ordering metadata.
    Actual URL values, bodies and credentials remain exclusively on the in-memory HTTP runner.
    """
    templates: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in observations:
        if str(item.get("type", "")) != "browser_request_template":
            continue
        parsed = safe_json_structure(item.get("value"))
        if not isinstance(parsed, dict):
            continue
        template_id = str(parsed.get("template_id", "") or "").strip()
        method = str(parsed.get("method", "GET") or "GET").upper()
        if not template_id or template_id in seen or method not in {
            "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
        }:
            continue
        seen.add(template_id)
        normalized = dict(parsed)
        normalized["template_id"] = template_id
        normalized["method"] = method
        try:
            normalized["sequence"] = max(0, int(parsed.get("sequence", 0) or 0))
        except (TypeError, ValueError):
            normalized["sequence"] = 0
        normalized["injection_points"] = [
            point
            for point in parsed.get("injection_points", []) or []
            if isinstance(point, dict)
        ]
        templates.append(normalized)
    return sorted(templates, key=lambda item: (item["sequence"], item["template_id"]))
