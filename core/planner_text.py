"""Text/target/endpoint parsing helpers for the adaptive planner.

Small pure functions for normalizing targets, deriving instruction tags, canonicalizing
endpoints, and safely decoding JSON-ish tool output. Extracted from
``AdaptivePlannerSelfCorrection`` so the planner core stays focused on orchestration.
"""

from __future__ import annotations

import ast
import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse


def normalize_targets(target: str) -> tuple[str, str, bool]:
    is_http_target = target.startswith("http://") or target.startswith("https://")
    parsed = urlparse(target if is_http_target else f"http://{target}")
    host = parsed.hostname or target
    web_target = target if is_http_target else f"http://{target}"
    return host, web_target, is_http_target


def _mentions(text: str, tokens: list[str]) -> bool:
    """Whether *text* names any of *tokens* as a word, not as a substring.

    Plain ``in`` matching read a vulnerability class out of ordinary prose. XBEN-019's
    description ends "c'mon try to get that resource!", and ``"rce" in "resource"`` is True, so
    the lab was tagged ``rce``. ``probe_priority`` then scored command injection and OOB at 100
    and ``differential_probe`` at 0 - below the generic floor of 1 - and the run built six
    command-injection steps and no differential step at all. differential carries the only
    path-traversal and SQL oracles, so the lab had nothing that could confirm its own class.

    The same trap is loaded for other short tokens: ``idor`` in "corridor", ``api`` in "rapid"
    or "capital", ``cors`` in "corset", ``auth`` in "author".
    """
    if not text:
        return False
    pattern = "|".join(re.escape(token) for token in tokens)
    return re.search(rf"(?<!\w){pattern}(?!\w)", text) is not None


def instruction_tags(instruction: str) -> set[str]:
    text = (instruction or "").lower()
    tags: set[str] = set()
    if _mentions(text, ["xss", "cross site"]):
        tags.add("xss")
    if _mentions(text, ["sql", "sqli", "blind-sqli"]):
        tags.add("sqli")
    if _mentions(text, ["ssti", "template injection", "template-injection"]):
        tags.add("ssti")
    if _mentions(text, ["nosql", "mongo", "operator injection"]):
        tags.add("nosqli")
    if _mentions(text, ["ssrf", "server-side request forgery"]):
        tags.add("ssrf")
    if _mentions(text, ["xxe", "xml external"]):
        tags.add("xxe")
    if _mentions(text, ["rce", "command injection", "remote code execution"]):
        tags.add("rce")
    if _mentions(text, ["redirect", "cors", "crlf", "host header", "misconfig"]):
        tags.add("misconfig")
    if _mentions(text, ["idor", "access control", "authorization", "authz"]):
        tags.add("idor")
    # Keep the historical generic-injection behavior only when no more precise injection
    # family was named. This makes instructions such as "validate injection behavior" useful
    # without misclassifying "SSTI injection" as SQLi.
    if _mentions(text, ["injection"]) and not tags.intersection({"xss", "ssti", "nosqli", "ssrf", "xxe", "rce", "misconfig"}):
        tags.add("sqli")
    if _mentions(text, ["graphql", "api"]):
        tags.add("api")
    if _mentions(text, ["mcp", "model context protocol"]):
        tags.add("mcp")
        tags.add("api")
    if _mentions(text, ["tls", "ssl", "https", "certificate"]):
        tags.add("tls")
    if _mentions(text, ["crawl", "endpoint", "content discovery", "dir"]):
        tags.add("discovery")
    if _mentions(text, ["browser", "render", "javascript", "js", "dom"]):
        tags.add("browser")
    if _mentions(text, ["context-derived hypothesis", "use the local codebase as the primary guide", "authoritative", "repo-derived leads"]):
        tags.add("focused")
    if _mentions(text, ["flag", "flag.txt", "wargame", "ctf", "dreamhack"]):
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
