"""Parse operator-captured HTTP traffic into an in-memory replay template.

The full request (including credentials) is handed directly to the runtime and is never
placed in a planner step. Planner-visible metadata contains only a template id, locations,
parameter names, and JSON paths so runlogs cannot accidentally persist session material.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import re
import shlex
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse


_SENSITIVE_NAMES = re.compile(
    r"(?:pass(?:word|wd)?|secret|token|authorization|cookie|session|csrf|jwt|api[_-]?key|"
    r"access[_-]?key|refresh|otp|pin|email|phone|ssn|credit|card)",
    re.IGNORECASE,
)
_SAFE_HEADER_MUTATION = re.compile(r"^x-(?:search|filter|query|object|resource|tenant|version)", re.IGNORECASE)


def _is_sensitive_name(value: str) -> bool:
    return bool(_SENSITIVE_NAMES.search(str(value or "")))


def _header_map(items: Iterable[tuple[str, str]]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for key, value in items:
        name = str(key).strip()
        if not name:
            continue
        existing = next((item for item in headers if item.lower() == name.lower()), "")
        if existing:
            separator = "; " if name.lower() == "cookie" else ", "
            headers[existing] = headers[existing] + separator + str(value).strip()
        else:
            headers[name] = str(value).strip()
    return headers


def _content_type(headers: dict[str, str]) -> str:
    for key, value in headers.items():
        if key.lower() == "content-type":
            return value.split(";", 1)[0].strip().lower()
    return ""


def _body_parts(headers: dict[str, str], body: str) -> tuple[str, Any]:
    content_type = _content_type(headers)
    stripped = body.strip()
    if "json" in content_type or (stripped.startswith(("{", "[")) and stripped.endswith(("}", "]"))):
        try:
            return "json", json.loads(body)
        except (TypeError, ValueError):
            return "raw", body
    if content_type == "application/x-www-form-urlencoded":
        return "form", parse_qsl(body, keep_blank_values=True)
    if content_type.startswith("multipart/form-data"):
        return "multipart", body
    return ("raw", body) if body else ("none", None)


def _json_points(value: Any, path: tuple[str | int, ...] = ()) -> list[dict[str, Any]]:
    points: list[dict[str, Any]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            key_text = str(key)
            if _is_sensitive_name(key_text):
                continue
            points.extend(_json_points(item, (*path, key_text)))
    elif isinstance(value, list):
        for index, item in enumerate(value[:20]):
            points.extend(_json_points(item, (*path, index)))
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool) and path:
        baseline = str(value)
        if baseline and len(baseline) <= 256:
            points.append(
                {
                    "name": str(path[-1]),
                    "location": "json",
                    "path": list(path),
                    "baseline_type": type(value).__name__,
                }
            )
    return points


def _path_points(url: str) -> list[dict[str, Any]]:
    segments = [segment for segment in urlparse(url).path.split("/") if segment]
    points: list[dict[str, Any]] = []
    for index, segment in enumerate(segments):
        if re.fullmatch(r"(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27,})", segment, flags=re.IGNORECASE):
            points.append({"name": f"path[{index}]", "location": "path", "path": [index]})
    return points


@dataclass
class ImportedRequest:
    method: str
    url: str
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    body_kind: str = "none"
    body: Any = field(default=None, repr=False)
    csrf: dict[str, str] = field(default_factory=dict, repr=False)
    source_format: str = "raw"

    def __post_init__(self) -> None:
        self.method = str(self.method or "GET").upper()
        parsed = urlparse(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"imported request requires an absolute HTTP(S) URL: {self.url}")
        self.headers = {
            str(key): str(value)
            for key, value in self.headers.items()
            if str(key).lower() not in {"host", "content-length", "connection", "proxy-connection"}
        }

    @property
    def template_id(self) -> str:
        material = json.dumps(
            {
                "method": self.method,
                "url": self.url,
                "headers": self.headers,
                "body_kind": self.body_kind,
                "body": self.body,
            },
            sort_keys=True,
            default=str,
            ensure_ascii=True,
        )
        return "req-" + sha256(material.encode("utf-8")).hexdigest()[:20]

    def injection_points(self) -> list[dict[str, Any]]:
        points: list[dict[str, Any]] = []
        for name, value in parse_qsl(urlparse(self.url).query, keep_blank_values=True):
            if not _is_sensitive_name(name) and len(value) <= 256:
                points.append({"name": name, "location": "query", "path": [name]})
        if self.body_kind == "form" and isinstance(self.body, list):
            for name, value in self.body:
                if not _is_sensitive_name(name) and len(str(value)) <= 256:
                    points.append({"name": str(name), "location": "data", "path": [str(name)]})
        elif self.body_kind == "json":
            points.extend(_json_points(self.body))
        for name in self.headers:
            if _SAFE_HEADER_MUTATION.match(name) and not _is_sensitive_name(name):
                points.append({"name": name, "location": "header", "path": [name]})
        points.extend(_path_points(self.url))
        deduped: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for point in points:
            key = (str(point.get("location", "")), json.dumps(point.get("path", []), sort_keys=True))
            if key not in seen:
                seen.add(key)
                deduped.append(point)
        return deduped

    def runtime_template(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "method": self.method,
            "url": self.url,
            "headers": dict(self.headers),
            "body_kind": self.body_kind,
            "body": self.body,
            "csrf": dict(self.csrf),
            "source_format": self.source_format,
            "injection_points": self.injection_points(),
        }

    def safe_metadata(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "method": self.method,
            "url": self.url,
            "body_kind": self.body_kind,
            "header_names": sorted(self.headers),
            "source_format": self.source_format,
            "injection_points": self.injection_points(),
            "csrf_refresh_configured": bool(self.csrf),
        }


def parse_raw_http(text: str, *, base_url: str = "") -> ImportedRequest:
    normalized = text.replace("\r\n", "\n")
    head, separator, body = normalized.partition("\n\n")
    lines = head.splitlines()
    if not lines:
        raise ValueError("empty HTTP request")
    match = re.match(r"^([A-Za-z]+)\s+(\S+)\s+HTTP/\d(?:\.\d)?$", lines[0].strip())
    if not match:
        raise ValueError("raw request must start with 'METHOD target HTTP/version'")
    method, target = match.group(1).upper(), match.group(2)
    header_pairs: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line.strip():
            continue
        if ":" not in line:
            raise ValueError(f"malformed HTTP header: {line}")
        key, value = line.split(":", 1)
        header_pairs.append((key, value))
    headers = _header_map(header_pairs)
    if target.startswith(("http://", "https://")):
        url = target
    else:
        origin = base_url.strip()
        if not origin:
            host = next((value for key, value in headers.items() if key.lower() == "host"), "")
            if not host:
                raise ValueError("relative raw request requires Host or --base-url")
            origin = f"http://{host}"
        url = urljoin(origin.rstrip("/") + "/", target.lstrip("/"))
    body_kind, parsed_body = _body_parts(headers, body if separator else "")
    return ImportedRequest(method, url, headers, body_kind, parsed_body, source_format="raw")


def parse_curl(text: str) -> ImportedRequest:
    tokens = shlex.split(text.strip())
    if not tokens or Path(tokens[0]).name != "curl":
        raise ValueError("curl input must start with curl")
    method = ""
    url = ""
    headers: list[tuple[str, str]] = []
    data_parts: list[str] = []
    use_get = False
    index = 1
    value_options = {
        "-X": "method", "--request": "method", "-H": "header", "--header": "header",
        "-d": "data", "--data": "data", "--data-raw": "data", "--data-binary": "data",
        "--data-urlencode": "data", "-b": "cookie", "--cookie": "cookie", "--url": "url",
    }
    ignored_value_options = {"-A", "--user-agent", "-e", "--referer", "-u", "--user", "-o", "--output"}
    while index < len(tokens):
        token = tokens[index]
        if token in value_options:
            if index + 1 >= len(tokens):
                raise ValueError(f"curl option requires a value: {token}")
            value = tokens[index + 1]
            kind = value_options[token]
            if kind == "method":
                method = value.upper()
            elif kind == "header":
                if ":" in value:
                    headers.append(tuple(value.split(":", 1)))
            elif kind == "data":
                data_parts.append(value)
            elif kind == "cookie":
                headers.append(("Cookie", value))
            else:
                url = value
            index += 2
            continue
        if token in ignored_value_options:
            index += 2
            continue
        if token in {"-G", "--get"}:
            use_get = True
            index += 1
            continue
        if token.startswith(("http://", "https://")):
            url = token
        index += 1
    if not url:
        raise ValueError("curl input has no HTTP(S) URL")
    body = "&".join(data_parts)
    if use_get and body:
        parsed = urlparse(url)
        query = parse_qsl(parsed.query, keep_blank_values=True) + parse_qsl(body, keep_blank_values=True)
        url = urlunparse(parsed._replace(query=urlencode(query, doseq=True)))
        body = ""
    header_map = _header_map(headers)
    if body and not _content_type(header_map):
        header_map["Content-Type"] = "application/x-www-form-urlencoded"
    body_kind, parsed_body = _body_parts(header_map, body)
    return ImportedRequest(method or ("POST" if body else "GET"), url, header_map, body_kind, parsed_body, source_format="curl")


def parse_har(text: str, *, entry_index: int = 0) -> ImportedRequest:
    data = json.loads(text)
    entries = ((data.get("log") or {}).get("entries") or []) if isinstance(data, dict) else []
    if not isinstance(entries, list) or not entries:
        raise ValueError("HAR contains no request entries")
    if entry_index < 0 or entry_index >= len(entries):
        raise ValueError(f"HAR entry index out of range: {entry_index}")
    request = entries[entry_index].get("request", {})
    if not isinstance(request, dict):
        raise ValueError("HAR entry has no request object")
    headers = _header_map(
        (str(item.get("name", "")), str(item.get("value", "")))
        for item in request.get("headers", []) or []
        if isinstance(item, dict)
    )
    cookies = [
        f"{item.get('name')}={item.get('value')}"
        for item in request.get("cookies", []) or []
        if isinstance(item, dict) and item.get("name")
    ]
    if cookies and not any(key.lower() == "cookie" for key in headers):
        headers["Cookie"] = "; ".join(cookies)
    post_data = request.get("postData", {}) if isinstance(request.get("postData"), dict) else {}
    body = str(post_data.get("text", "") or "")
    mime = str(post_data.get("mimeType", "") or "")
    if mime and not _content_type(headers):
        headers["Content-Type"] = mime
    if not body and isinstance(post_data.get("params"), list):
        body = urlencode(
            [
                (str(item.get("name", "")), str(item.get("value", "")))
                for item in post_data["params"]
                if isinstance(item, dict) and item.get("name")
            ],
            doseq=True,
        )
    body_kind, parsed_body = _body_parts(headers, body)
    return ImportedRequest(
        str(request.get("method", "GET")),
        str(request.get("url", "")),
        headers,
        body_kind,
        parsed_body,
        source_format="har",
    )


def load_imported_request(
    path: str | Path,
    *,
    input_format: str = "auto",
    base_url: str = "",
    har_entry: int = 0,
    csrf_url: str = "",
    csrf_field: str = "",
    csrf_header: str = "",
) -> ImportedRequest:
    text = Path(path).read_text(encoding="utf-8")
    selected = input_format.lower().strip()
    if selected == "auto":
        stripped = text.lstrip()
        if stripped.startswith("curl "):
            selected = "curl"
        elif stripped.startswith("{") and '"log"' in stripped[:1000]:
            selected = "har"
        else:
            selected = "raw"
    if selected == "raw":
        imported = parse_raw_http(text, base_url=base_url)
    elif selected == "curl":
        imported = parse_curl(text)
    elif selected == "har":
        imported = parse_har(text, entry_index=har_entry)
    else:
        raise ValueError(f"unsupported request input format: {input_format}")
    if csrf_field or csrf_header:
        if not csrf_url:
            raise ValueError("CSRF refresh requires --csrf-url")
        imported.csrf = {"url": csrf_url, "field": csrf_field, "header": csrf_header}
    return imported
