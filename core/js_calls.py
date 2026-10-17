"""Preserve the request *shape* of JavaScript API calls, not just their URL.

The recall bottleneck this module removes: ``js_routes``/``_extract_js_urls`` keep only the
path out of ``fetch('/check_service', {method:'POST', ...})``, so every discovered JS API
reaches the planner as a bare URL and gets replayed as a plain GET. An endpoint whose handler
only exists for ``POST`` + a JSON/XML body is then never actually entered: the crawl sees the
door but always knocks with the wrong method. Two measured misses came from exactly this —
a command-injection endpoint reached by ``GET`` once instead of ``POST {"service_name": ...}``,
and a SOAP endpoint whose ``application/xml`` body was never sent at all.

What is emitted is the call the page itself makes, reconstructed only from what the source
states literally: the method, the ``Content-Type``, and either the JSON *key names* or a body
literal resolved from a same-document assignment. Values are never invented here, and a body
that depends on runtime state is reported as ``dynamic`` rather than guessed — a caller that
needs to send something still has to supply its own benign baseline, and the spec records
which part was observed. Pure and deterministic; no network, no LLM.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

# How far past the URL argument to look for the options object, and how much of a resolved
# body literal to keep. Both bound the work per call site and the prompt/step payload size.
_OPTIONS_WINDOW = 4000
_MAX_BODY_TEMPLATE = 2048
_MAX_LITERAL = 4096

_FETCH_RE = re.compile(r"\bfetch\(\s*(['\"`])(?P<url>[^'\"`\n]+)\1")
_AXIOS_RE = re.compile(
    r"\baxios\.(?P<method>get|post|put|patch|delete)\(\s*(['\"`])(?P<url>[^'\"`\n]+)\2",
    re.IGNORECASE,
)
_AJAX_RE = re.compile(r"\$\s*\.\s*ajax\s*\(\s*\{", re.IGNORECASE)
_AJAX_URL_RE = re.compile(r"\burl\s*:\s*(['\"`])(?P<url>[^'\"`\n]+)\1")
_AJAX_METHOD_RE = re.compile(r"\b(?:type|method)\s*:\s*['\"`]\s*(?P<method>[A-Za-z]+)\s*['\"`]", re.IGNORECASE)
_AJAX_DATA_RE = re.compile(r"\bdata\s*:\s*")
_AJAX_CONTENT_TYPE_RE = re.compile(r"\bcontentType\s*:\s*['\"`](?P<value>[^'\"`]+)['\"`]", re.IGNORECASE)
_METHOD_RE = re.compile(r"\bmethod\s*:\s*['\"`]\s*(?P<method>[A-Za-z]+)\s*['\"`]")
_CONTENT_TYPE_RE = re.compile(
    r"['\"`]?\bContent-Type\b['\"`]?\s*:\s*['\"`](?P<value>[^'\"`]+)['\"`]",
    re.IGNORECASE,
)
_BODY_RE = re.compile(r"\bbody\s*:\s*")
_STRINGIFY_RE = re.compile(r"^JSON\.stringify\(\s*")
_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*")
# ``{ service_name: service }`` / ``{ "service_name": x }`` - key names only, never the values.
_JSON_KEY_RE = re.compile(r"['\"`]?([A-Za-z_$][A-Za-z0-9_$-]*)['\"`]?\s*:")
# ``{ query }`` - ES6 shorthand names the field with a bare identifier, so the key regex
# above (which needs a colon) sees nothing. Anchored on a brace or comma to avoid matching a
# value or a nested key.
_SHORTHAND_RE = re.compile(r"[{,]\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?=[,}])")
_ASSIGNMENT_RE = re.compile(
    r"\b(?:const|let|var)\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?P<quote>['\"`])",
)
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})


def _balanced(text: str, start: int, opener: str, closer: str) -> str:
    """Return ``text[start:]`` up to the bracket matching the one at *start*, or ``""``."""
    if start >= len(text) or text[start] != opener:
        return ""
    depth = 0
    quote = ""
    for index in range(start, min(len(text), start + _OPTIONS_WINDOW)):
        char = text[index]
        if quote:
            if char == "\\":
                continue
            if char == quote:
                quote = ""
            continue
        if char in "'\"`":
            quote = char
            continue
        if char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return ""


def _literal_assignments(body: str) -> dict[str, str]:
    """Map identifiers to their same-document string literal (``const x = `...```).

    This is what lets a ``body: accountInfoXml`` reference resolve to the XML the page really
    posts, without guessing: the literal is read out of the same source that names it.
    """
    resolved: dict[str, str] = {}
    for match in _ASSIGNMENT_RE.finditer(body or ""):
        quote = match.group("quote")
        start = match.end() - 1
        literal = _balanced(body, start, quote, quote) if quote == "`" else ""
        if not literal:
            # Non-backtick literals cannot span lines, so a plain scan to the closing quote is
            # both correct and cheaper than bracket matching.
            end = body.find(quote, match.end())
            literal = body[match.end() - 1 : end + 1] if end != -1 else ""
        inner = literal[1:-1] if len(literal) >= 2 else ""
        if inner and len(inner) <= _MAX_LITERAL:
            resolved.setdefault(match.group("name"), inner)
    return resolved


def _parse_body(expression: str, assignments: dict[str, str]) -> tuple[list[str], str, str]:
    """Classify a ``body:`` expression as ``(field_names, template, source)``."""
    expression = expression.strip()
    if not expression:
        return [], "", "none"

    stringify = _STRINGIFY_RE.match(expression)
    if stringify:
        obj = _balanced(expression, stringify.end(), "{", "}")
        if obj:
            fields: list[str] = []
            for name in _JSON_KEY_RE.findall(obj):
                if name not in fields:
                    fields.append(name)
            if not fields:
                # ``JSON.stringify({ query })``: shorthand property syntax, so the whole body
                # was written off as dynamic although the field is named right there.
                for name in _SHORTHAND_RE.findall(obj):
                    if name not in fields:
                        fields.append(name)
            if fields:
                # A field whose same-document assignment is a template literal is still literal
                # source text, so keep it with its ``${...}`` markers rather than discarding the
                # body: the markers are where the page interpolates, which is what a caller
                # needs to see. No value is invented - the markers are reported, not resolved.
                for name in fields:
                    literal = assignments.get(name, "")
                    if literal and "${" in literal:
                        return fields, literal[:_MAX_BODY_TEMPLATE], "template_literal"
                return fields, "", "static_json"
        return [], "", "dynamic"

    if expression[0] in "'\"`":
        literal = _balanced(expression, 0, expression[0], expression[0])
        if not literal:
            end = expression.find(expression[0], 1)
            literal = expression[: end + 1] if end != -1 else ""
        inner = literal[1:-1] if len(literal) >= 2 else ""
        if inner and "${" not in inner:
            return [], inner[:_MAX_BODY_TEMPLATE], "static_literal"
        return [], "", "dynamic"

    identifier = _IDENT_RE.match(expression)
    if identifier:
        literal = assignments.get(identifier.group(0), "")
        if literal and "${" not in literal:
            return [], literal[:_MAX_BODY_TEMPLATE], "static_literal"
    return [], "", "dynamic"


def _options_for(body: str, after: int) -> str:
    """Return the options object literal that follows a call's URL argument."""
    window = body[after : after + _OPTIONS_WINDOW]
    comma = window.find(",")
    if comma == -1:
        return ""
    brace = window.find("{", comma)
    if brace == -1 or window[comma + 1 : brace].strip():
        return ""
    return _balanced(window, brace, "{", "}")


def _spec(raw_url: str, base_url: str, options: str, default_method: str, assignments: dict[str, str], *, ajax: bool = False) -> dict[str, Any] | None:
    lowered = raw_url.lower()
    if not raw_url or lowered.startswith(("javascript:", "data:", "blob:", "mailto:")):
        return None

    method = default_method
    method_match = (_AJAX_METHOD_RE if ajax else _METHOD_RE).search(options)
    if method_match:
        candidate = method_match.group("method").upper()
        if candidate in _METHODS:
            method = candidate

    content_type_match = (_AJAX_CONTENT_TYPE_RE if ajax else _CONTENT_TYPE_RE).search(options)
    content_type = content_type_match.group("value").strip() if content_type_match else ""

    body_fields: list[str] = []
    body_template = ""
    body_source = "none"
    body_match = _BODY_RE.search(options)
    if body_match:
        body_fields, body_template, body_source = _parse_body(options[body_match.end() :], assignments)
    if ajax:
        data_match = _AJAX_DATA_RE.search(options)
        if data_match:
            value = options[data_match.end() :].lstrip()
            data_object = _balanced(value, 0, "{", "}")
            if data_object:
                body_fields = list(dict.fromkeys(_JSON_KEY_RE.findall(data_object)))
                if body_fields and not content_type:
                    content_type = "application/x-www-form-urlencoded"
                    body_source = "form_fields"
            else:
                body_fields, body_template, body_source = _parse_body(value, assignments)

    # A plain GET with no body and no content type says nothing the existing endpoint
    # extraction does not already say, and replaying it would spend request budget twice.
    if method == "GET" and not content_type and body_source == "none":
        return None

    return {
        "url": urljoin(base_url, raw_url),
        "method": method,
        "content_type": content_type,
        "body_fields": body_fields,
        "body_template": body_template,
        "body_source": body_source,
        "source_url": base_url,
    }


def extract_js_call_specs(body: str, base_url: str, *, max_calls: int = 20) -> list[dict[str, Any]]:
    """Emit one call spec per non-trivial ``fetch``/``axios`` call site in *body*.

    Plain GETs are skipped on purpose: they are already covered by URL extraction. Only calls
    that carry a method, a ``Content-Type``, or a body — the ones a GET replay cannot enter —
    are returned, deduplicated by ``(method, url, content_type)``.
    """
    text = body or ""
    assignments = _literal_assignments(text)
    specs: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    candidates: list[tuple[str, str, str, bool]] = []
    for match in _FETCH_RE.finditer(text):
        candidates.append((match.group("url").strip(), _options_for(text, match.end()), "GET", False))
    for match in _AXIOS_RE.finditer(text):
        candidates.append((match.group("url").strip(), _options_for(text, match.end()), match.group("method").upper(), False))
    for match in _AJAX_RE.finditer(text):
        options = _balanced(text, match.end() - 1, "{", "}")
        url_match = _AJAX_URL_RE.search(options)
        if url_match:
            candidates.append((url_match.group("url").strip(), options, "GET", True))

    for raw_url, options, default_method, ajax in candidates:
        spec = _spec(raw_url, base_url, options, default_method, assignments, ajax=ajax)
        if spec is None:
            continue
        key = (spec["method"], spec["url"], spec["content_type"])
        if key in seen:
            continue
        seen.add(key)
        specs.append(spec)
        if len(specs) >= max_calls:
            break
    return specs
