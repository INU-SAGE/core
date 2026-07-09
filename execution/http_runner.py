from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import importlib
import json
import queue
import re
import threading
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse

import requests

from sage.core.deterministic import endpoint_observations, extract_endpoints_from_text


class _ObservationHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self._title_parts: list[str] = []
        self._in_title = False
        self._current_form: dict[str, Any] | None = None

    @property
    def title(self) -> str:
        return "".join(self._title_parts).strip()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key.lower(): value or "" for key, value in attrs}
        tag = tag.lower()
        if tag == "title":
            self._in_title = True
            return
        if tag == "a" and attr_map.get("href"):
            self.links.append(attr_map["href"])
            return
        if tag == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"])
            return
        if tag == "form":
            self._current_form = {
                "action": attr_map.get("action", ""),
                "method": (attr_map.get("method", "get") or "get").upper(),
                "fields": [],
            }
            return
        if tag in {"input", "textarea", "select"} and self._current_form is not None:
            name = attr_map.get("name", "").strip()
            if name:
                self._current_form["fields"].append(name)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
            return
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)


@dataclass
class HTTPRunner:
    sessions: dict[str, requests.Session] = field(default_factory=dict)
    known_forms: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    @staticmethod
    def _session_key(target: str) -> str:
        parsed = urlparse(target if "://" in target else f"http://{target}")
        scheme = parsed.scheme or "http"
        netloc = parsed.netloc or parsed.path
        return f"{scheme}://{netloc}"

    def _session(self, target: str) -> requests.Session:
        key = self._session_key(target)
        if key not in self.sessions:
            self.sessions[key] = requests.Session()
        return self.sessions[key]

    @staticmethod
    def _build_url(target: str, request_cfg: dict[str, Any]) -> str:
        if request_cfg.get("url"):
            return str(request_cfg["url"])
        path = str(request_cfg.get("path", "") or "")
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return urljoin(target.rstrip("/") + "/", path.lstrip("/"))

    @staticmethod
    def _normalize_mapping(value: Any) -> dict[str, Any]:
        return value if isinstance(value, dict) else {}

    @staticmethod
    def _normalize_body(value: Any) -> Any:
        if isinstance(value, (dict, str, bytes)):
            return value
        return None

    def ingest_cached_observations(self, observations: list[dict[str, Any]]) -> None:
        for item in observations:
            if str(item.get("type", "")) != "form":
                continue
            raw = item.get("value", "")
            try:
                form = json.loads(str(raw))
            except Exception:
                continue
            if not isinstance(form, dict):
                continue
            source_url = str(form.get("source_url", "") or "")
            if not source_url:
                continue
            existing = self.known_forms.setdefault(source_url, [])
            if form not in existing:
                existing.append(form)

    def _extract_observations(
        self,
        target: str,
        request_cfg: dict[str, Any],
        response: requests.Response,
    ) -> list[dict[str, Any]]:
        observations: list[dict[str, Any]] = []
        response_url = response.url
        observations.append({"type": "endpoint", "value": response_url, "confidence": 0.95})
        observations.append({"type": "http_status", "value": str(response.status_code), "confidence": 0.95})

        content_type = response.headers.get("Content-Type", "")
        if content_type:
            observations.append({"type": "service", "value": content_type, "confidence": 0.7})
            lowered_content_type = content_type.lower()
            if "json" in lowered_content_type:
                observations.append({"type": "api_finding", "value": "json_response", "confidence": 0.75})
            if "graphql" in lowered_content_type:
                observations.append({"type": "api_finding", "value": "graphql_content_type", "confidence": 0.8})

        for header_name in ("Server", "X-Powered-By", "WWW-Authenticate"):
            header_value = response.headers.get(header_name)
            if header_value:
                observations.append(
                    {
                        "type": "service",
                        "value": f"{header_name.lower()}:{header_value}",
                        "confidence": 0.72,
                    }
                )

        parsed = urlparse(response_url)
        for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
            observations.append({"type": "parameter", "value": key, "confidence": 0.8})

        body = response.text or ""
        parser = _ObservationHTMLParser()
        try:
            parser.feed(body)
        except Exception:
            pass

        if parser.title:
            observations.append({"type": "service", "value": f"title:{parser.title}", "confidence": 0.7})

        for link in parser.links[:50]:
            absolute = urljoin(response_url, link)
            observations.append({"type": "endpoint", "value": absolute, "confidence": 0.75})
            lowered_link = absolute.lower()
            if "graphql" in lowered_link:
                observations.append({"type": "api_finding", "value": "graphql_endpoint", "confidence": 0.82})
            if any(token in lowered_link for token in ("login", "signin", "auth")):
                observations.append({"type": "auth_surface", "value": absolute, "confidence": 0.8})

        for script_src in parser.scripts[:20]:
            absolute = urljoin(response_url, script_src)
            observations.append({"type": "endpoint", "value": absolute, "confidence": 0.65})

        for redirect_path in self._extract_js_redirects(body)[:10]:
            observations.append({"type": "endpoint", "value": urljoin(response_url, redirect_path), "confidence": 0.7})

        extracted_urls = []
        for js_url in self._extract_js_urls(body)[:20]:
            extracted_urls.append(urljoin(response_url, js_url))
        extracted_urls.extend(extract_endpoints_from_text(body, response_url, limit=80))
        seen_extracted: set[str] = set()
        for absolute in extracted_urls:
            if absolute in seen_extracted:
                continue
            seen_extracted.add(absolute)
            observations.append({"type": "endpoint", "value": absolute, "confidence": 0.74})
            observations.extend(endpoint_observations(absolute))

        for form in parser.forms[:20]:
            action = urljoin(response_url, str(form.get("action", "") or ""))
            method = str(form.get("method", "GET")).upper()
            fields = [field for field in form.get("fields", []) if isinstance(field, str)]
            stored_form = {"action": action, "method": method, "fields": fields, "source_url": response_url}
            self.known_forms.setdefault(response_url, []).append(stored_form)
            observations.append(
                {
                    "type": "form",
                    "value": json.dumps(stored_form, ensure_ascii=True),
                    "confidence": 0.85,
                }
            )
            if any(field.lower() in {"username", "password", "email"} for field in fields):
                observations.append({"type": "auth_surface", "value": action or response_url, "confidence": 0.82})
            for field in fields:
                observations.append({"type": "parameter", "value": field, "confidence": 0.8})

        request_values: list[str] = []
        for mapping_key in ("params", "data", "json"):
            mapping = self._normalize_mapping(request_cfg.get(mapping_key))
            for value in mapping.values():
                if isinstance(value, (str, int, float)) and str(value):
                    request_values.append(str(value))

        for value in request_values[:20]:
            if value and value in body:
                observations.append({"type": "reflection", "value": value, "confidence": 0.85})

        lowered_body = body.lower()
        observations.extend(self._marker_execution_hints(request_values, body))
        if "__schema" in lowered_body or '"query"' in lowered_body and "graphql" in lowered_body:
            observations.append({"type": "api_finding", "value": "graphql_response_hint", "confidence": 0.76})
        if any(token in lowered_body for token in ("csrf", "csrf_token", "_token")):
            observations.append({"type": "security_control", "value": "csrf_token_present", "confidence": 0.72})
        if response.status_code in {401, 403}:
            observations.append({"type": "auth_signal", "value": str(response.status_code), "confidence": 0.78})
        if response.status_code >= 500:
            observations.append({"type": "vuln", "value": "server_error_from_input", "confidence": 0.78})

        observations.extend(self._impact_hints_from_body(body, content_type=content_type))
        observations.extend(self._json_hints_from_body(response_url, content_type, body))

        deduped: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for item in observations:
            key = (str(item.get("type", "")), str(item.get("value", "")))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)
        return deduped

    @staticmethod
    def _extract_js_redirects(body: str) -> list[str]:
        redirects: list[str] = []
        for pattern in (
            r"window\.location\.href\s*=\s*['\"]([^'\"]+)['\"]",
            r"location\.href\s*=\s*['\"]([^'\"]+)['\"]",
            r"window\.location\s*=\s*['\"]([^'\"]+)['\"]",
        ):
            for match in re.finditer(pattern, body or "", flags=re.IGNORECASE):
                value = match.group(1).strip()
                if value:
                    redirects.append(value)
        return redirects

    @staticmethod
    def _extract_js_urls(body: str) -> list[str]:
        urls: list[str] = []
        for pattern in (
            r"\bfetch\(\s*['\"]([^'\"]+)['\"]",
            r"\baxios\.(?:get|post|put|delete)\(\s*['\"]([^'\"]+)['\"]",
            r"\$\.ajax\(\s*\{[^}]*\burl\s*:\s*['\"]([^'\"]+)['\"]",
            r"\$\.get(?:JSON)?\(\s*['\"]([^'\"]+)['\"]",
            r"\$\.post\(\s*['\"]([^'\"]+)['\"]",
        ):
            for match in re.finditer(pattern, body or "", flags=re.IGNORECASE | re.DOTALL):
                value = match.group(1).strip()
                if value and not value.lower().startswith(("javascript:", "data:")) and value not in urls:
                    urls.append(value)
        return urls

    @staticmethod
    def _json_hints_from_body(response_url: str, content_type: str, body: str) -> list[dict[str, Any]]:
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

    @staticmethod
    def _marker_execution_hints(request_values: list[str], body: str) -> list[dict[str, Any]]:
        lowered_body = (body or "").lower()
        hints: list[dict[str, Any]] = []
        for value in request_values[:20]:
            text = str(value or "")
            lowered_value = text.lower()
            if "echo " not in lowered_value:
                continue
            if not any(token in text for token in ("&&", ";", "|", "$(", "`")):
                continue
            marker = lowered_value.split("echo ", 1)[1].strip().split()[0] if "echo " in lowered_value else ""
            if marker and marker in lowered_body and ("ping statistics" in lowered_body or "64 bytes from" in lowered_body):
                hints.append({"type": "vuln", "value": "command_execution_output", "confidence": 0.98})
                hints.append({"type": "capability", "value": "shell_command_execution", "confidence": 0.97})
                break
        return hints

    @staticmethod
    def _impact_hints_from_body(body: str, content_type: str = "") -> list[dict[str, Any]]:
        lowered = (body or "").lower()
        lowered_content_type = (content_type or "").lower()
        hints: list[dict[str, Any]] = []
        for account in re.findall(r'alert\("hello\s+([^"]+)"\)', body or "", flags=re.IGNORECASE):
            user = account.strip()
            if user:
                hints.append({"type": "auth_signal", "value": f"login_success:{user}", "confidence": 0.93})
                hints.append({"type": "capability", "value": "valid_credentials_found", "confidence": 0.9})
        if "invalid password" in lowered:
            hints.append({"type": "auth_signal", "value": "account_exists_password_invalid", "confidence": 0.86})
        if "user not found" in lowered:
            hints.append({"type": "auth_signal", "value": "account_not_found", "confidence": 0.84})
        if "only admin can edit user profile" in lowered:
            hints.append({"type": "auth_signal", "value": "admin_required", "confidence": 0.88})
        flag_match = re.search(r"(?i)\b(?:flag|dh|dreamhack)\{[^}\s]{1,200}\}", body or "")
        if flag_match:
            hints.append({"type": "secret", "value": flag_match.group(0), "confidence": 0.99})
        if flag_match or "flag{" in lowered or "dh{" in lowered or "dreamhack{" in lowered:
            hints.append({"type": "vuln", "value": "flag_like_secret_disclosed", "confidence": 0.99})
            hints.append({"type": "capability", "value": "challenge_goal_reached", "confidence": 0.99})
        if any(
            token in lowered
            for token in (
                "you have an error in your sql syntax",
                "mysql_fetch",
                "ora-01756",
                "sqlite error",
                "postgresql query failed",
                "sqlstate[",
                "syntax error at or near",
            )
        ):
            hints.append({"type": "vuln", "value": "sql_error_disclosure", "confidence": 0.9})
            hints.append({"type": "capability", "value": "sql_input_reaches_parser", "confidence": 0.86})
        if any(token in lowered for token in ("traceback (most recent call last)", "werkzeug debugger", "jinja2.exceptions")):
            hints.append({"type": "vuln", "value": "debug_error_disclosure", "confidence": 0.88})
        command_output_allowed = not any(token in lowered_content_type for token in ("javascript", "css", "font", "image"))
        if command_output_allowed and "uid=" in lowered and "gid=" in lowered:
            hints.append({"type": "vuln", "value": "command_execution_output", "confidence": 0.97})
            hints.append({"type": "capability", "value": "shell_command_execution", "confidence": 0.95})
        elif command_output_allowed and ("uid=" in lowered or "gid=" in lowered or " groups=" in lowered):
            hints.append({"type": "vuln", "value": "possible_command_output", "confidence": 0.88})
        if command_output_allowed and ("root:x:0:0:" in lowered or "/bin/bash" in lowered and "root:" in lowered):
            hints.append({"type": "vuln", "value": "file_read_output", "confidence": 0.96})
            hints.append({"type": "capability", "value": "arbitrary_file_read", "confidence": 0.93})
        if "ping statistics" in lowered or "bytes from" in lowered:
            hints.append({"type": "capability", "value": "network_command_output", "confidence": 0.8})
        return hints

    @staticmethod
    def _http_like_output(response: requests.Response, body_override: str | None = None) -> str:
        status_line = f"HTTP/1.1 {response.status_code} {response.reason or ''}".rstrip()
        header_lines = [status_line]
        for key, value in response.headers.items():
            header_lines.append(f"{key}: {value}")
        body = response.text if body_override is None else body_override
        return "\r\n".join(header_lines) + "\r\n\r\n" + (body or "")

    @staticmethod
    def _dedupe_observations(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
        deduped: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for item in observations:
            key = (str(item.get("type", "")), str(item.get("value", "")))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)
        return deduped

    @staticmethod
    def _load_mcp_parser():
        module = importlib.import_module("sage.parsers.api.mcp")
        return getattr(module, "parse")

    @staticmethod
    def _extract_sse_endpoint(response: requests.Response) -> tuple[str, str]:
        body_lines: list[str] = []
        current_event = ""
        endpoint = ""
        for raw_line in response.iter_lines(decode_unicode=True):
            if raw_line is None:
                continue
            line = raw_line.rstrip("\r")
            body_lines.append(line)
            stripped = line.strip()
            if stripped.startswith("event:"):
                current_event = stripped[6:].strip()
            elif stripped.startswith("data:"):
                data = stripped[5:].strip()
                if current_event == "endpoint" and data:
                    endpoint = data
                    break
        return endpoint, "\n".join(body_lines)

    def _open_mcp_sse_transport(self, target: str, timeout: int) -> tuple[str, requests.Response | None, dict[str, Any] | None]:
        endpoint_queue: queue.Queue[str | None] = queue.Queue(maxsize=1)
        ready = threading.Event()
        stop = threading.Event()
        message_ready = threading.Event()
        lock = threading.Lock()
        holder: dict[str, Any] = {"response": None, "body": "", "error": None}

        def _worker() -> None:
            try:
                response = requests.get(
                    target,
                    headers={"Accept": "text/event-stream"},
                    stream=True,
                    timeout=(min(timeout, 5), timeout),
                    allow_redirects=True,
                )
                holder["response"] = response
                content_type = str(response.headers.get("Content-Type", "")).lower()
                if not response.ok or "text/event-stream" not in content_type:
                    holder["body"] = response.text or ""
                    endpoint_queue.put(None)
                    ready.set()
                    return
                body_lines: list[str] = []
                current_event = ""
                endpoint = ""
                for raw_line in response.iter_lines(decode_unicode=True):
                    if raw_line is None:
                        continue
                    line = raw_line.rstrip("\r")
                    body_lines.append(line)
                    with lock:
                        holder["body"] = "\n".join(body_lines)
                    stripped = line.strip()
                    if stripped.startswith("event:"):
                        current_event = stripped[6:].strip()
                    elif stripped.startswith("data:"):
                        data = stripped[5:].strip()
                        if current_event == "endpoint" and data and not endpoint:
                            endpoint = data
                            endpoint_queue.put(endpoint)
                            ready.set()
                        if data.startswith("{") and '"jsonrpc"' in data:
                            message_ready.set()
                    if stop.is_set():
                        break
                with lock:
                    holder["body"] = "\n".join(body_lines)
                if not ready.is_set():
                    endpoint_queue.put(endpoint or None)
                    ready.set()
            except Exception as exc:
                holder["error"] = exc
                if not ready.is_set():
                    endpoint_queue.put(None)
                    ready.set()
            finally:
                stop.wait(2)
                response = holder.get("response")
                if response is not None:
                    try:
                        response.close()
                    except Exception:
                        pass

        thread = threading.Thread(target=_worker, daemon=True)
        thread.start()
        ready.wait(timeout=min(timeout, 10))
        endpoint = endpoint_queue.get_nowait() if not endpoint_queue.empty() else None
        error = holder.get("error")
        if error is not None:
            raise error
        response = holder.get("response")
        controller = {
            "stop": stop,
            "ready": message_ready,
            "get_body": lambda: str(holder.get("body", "")),
            "close": lambda: (stop.set(), thread.join(timeout=1)),
        }
        if not endpoint or response is None:
            controller["close"]()
            return "", response, None
        return str(endpoint), response, controller

    @staticmethod
    def _mcp_payload(request_cfg: dict[str, Any]) -> dict[str, Any]:
        payload = request_cfg.get("payload")
        if isinstance(payload, dict):
            return payload
        if isinstance(payload, str) and payload.strip():
            try:
                parsed = json.loads(payload)
                return parsed if isinstance(parsed, dict) else {}
            except Exception:
                return {}
        method_name = str(request_cfg.get("jsonrpc_method", "initialize")).strip() or "initialize"
        return {"jsonrpc": "2.0", "id": 1, "method": method_name, "params": {}}

    def _run_mcp_probe(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        target = str(step.get("target", ""))
        timeout = int(step.get("timeout_sec", 60))
        payload = self._mcp_payload(request_cfg)
        session = self._session(target)
        parser = self._load_mcp_parser()
        common_headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        errors: list[str] = []

        # Try SSE-style remote MCP first: GET stream, extract endpoint event, then POST JSON-RPC.
        try:
            endpoint, sse_response, controller = self._open_mcp_sse_transport(target=target, timeout=timeout)
            if sse_response is not None and endpoint and controller is not None:
                try:
                    post_url = urljoin(sse_response.url, endpoint)
                    rpc_response = requests.post(
                        post_url,
                        json=payload,
                        headers=common_headers,
                        timeout=timeout,
                        allow_redirects=True,
                    )
                    controller["ready"].wait(timeout=min(timeout, 5))
                    sse_body = controller["get_body"]()
                    parse_source = (
                        self._http_like_output(sse_response, body_override=sse_body)
                        if sse_body and '"jsonrpc"' in sse_body
                        else self._http_like_output(rpc_response)
                    )
                    parsed = parser(parse_source, "", step) or {}
                    observations = list(parsed.get("observations", []))
                    observations.extend(
                        [
                            {"type": "service", "value": "mcp_sse", "confidence": 0.92},
                            {"type": "endpoint", "value": sse_response.url, "confidence": 0.88},
                            {"type": "endpoint", "value": post_url, "confidence": 0.9},
                            {"type": "mcp_transport", "value": "sse", "confidence": 0.95},
                        ]
                    )
                    return {
                        "observations": self._dedupe_observations(observations),
                        "stdout": self._http_like_output(sse_response, body_override=sse_body) + "\n\n" + self._http_like_output(rpc_response),
                        "stderr": "",
                        "exit_code": 0 if rpc_response.ok else 1,
                        "runner": "builtin",
                    }
                finally:
                    controller["close"]()
            elif sse_response is not None:
                errors.append("sse endpoint event not found")
        except requests.Timeout:
            errors.append("mcp sse probe timeout")
        except requests.RequestException as exc:
            errors.append(str(exc))

        # Fallback: direct HTTP JSON-RPC POST to the target.
        try:
            rpc_response = session.post(
                target,
                json=payload,
                headers=common_headers,
                timeout=timeout,
                allow_redirects=True,
            )
        except requests.Timeout:
            errors.append(f"mcp direct probe timeout after {timeout}s")
            return {
                "observations": [],
                "stdout": "",
                "stderr": "; ".join(errors),
                "exit_code": 124,
                "runner": "builtin",
            }
        except requests.RequestException as exc:
            errors.append(str(exc))
            return {
                "observations": [],
                "stdout": "",
                "stderr": "; ".join(errors),
                "exit_code": 1,
                "runner": "builtin",
            }

        parsed = parser(self._http_like_output(rpc_response), "", step) or {}
        observations = list(parsed.get("observations", []))
        observations.append({"type": "mcp_transport", "value": "direct_http_jsonrpc", "confidence": 0.95})
        return {
            "observations": self._dedupe_observations(observations),
            "stdout": self._http_like_output(rpc_response),
            "stderr": "; ".join(errors),
            "exit_code": 0 if rpc_response.ok else 1,
            "runner": "builtin",
        }

    def _resolve_form(self, request_cfg: dict[str, Any], default_target: str) -> dict[str, Any] | None:
        source_url = str(request_cfg.get("source_url", "") or default_target)
        forms = list(self.known_forms.get(source_url, []))
        if not forms:
            for form_list in self.known_forms.values():
                forms.extend(form_list)
        action_hint = str(request_cfg.get("action", "")).strip().lower()
        index = request_cfg.get("form_index")
        if isinstance(index, int) and 0 <= index < len(forms):
            return forms[index]
        if action_hint:
            for form in forms:
                action = str(form.get("action", "")).lower()
                if action_hint in action:
                    return form
        return forms[0] if forms else None

    def _run_form_submit(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        target = str(step.get("target", ""))
        form = self._resolve_form(request_cfg=request_cfg, default_target=target)
        fields = request_cfg.get("fields", {})
        fields = fields if isinstance(fields, dict) else {}
        explicit_action = str(request_cfg.get("action", "") or "").strip()
        if not form and explicit_action and fields:
            form = {
                "action": explicit_action,
                "method": str(request_cfg.get("method", "POST") or "POST").upper(),
                "fields": list(fields.keys()),
                "source_url": str(request_cfg.get("source_url", "") or target),
            }
        if not form:
            return {
                "observations": [],
                "stdout": "",
                "stderr": "no matching known form",
                "exit_code": 2,
                "runner": "builtin",
            }
        action = str(form.get("action", "") or target)
        method = str(request_cfg.get("method") or form.get("method", "GET")).upper()
        payload = {
            "method": method,
            "url": action,
            "params": fields if method == "GET" else {},
            "data": fields if method != "GET" else {},
            "headers": request_cfg.get("headers", {}),
            "allow_redirects": request_cfg.get("allow_redirects", True),
        }
        synthetic_step = {**step, "tool": "http_request", "params": payload}
        return self.run(synthetic_step, {"runners": {"builtin": {"kind": "http_request"}}})

    def run(self, step: dict, tool: dict) -> dict:
        request_cfg = step.get("params", {}) or {}
        builtin_kind = str(tool.get("runners", {}).get("builtin", {}).get("kind", "")).strip()
        if builtin_kind == "mcp_probe":
            return self._run_mcp_probe(step=step, request_cfg=request_cfg)
        if step.get("tool") == "form_submit":
            return self._run_form_submit(step=step, request_cfg=request_cfg)
        if isinstance(request_cfg.get("sequence"), list):
            return self._run_sequence(step=step, request_cfg=request_cfg)
        method = str(request_cfg.get("method", "GET")).upper()
        timeout = int(step.get("timeout_sec", 60))
        target = str(step.get("target", ""))
        url = self._build_url(target, request_cfg)
        params = self._normalize_mapping(request_cfg.get("params"))
        data = self._normalize_body(request_cfg.get("data"))
        json_body = request_cfg.get("json") if isinstance(request_cfg.get("json"), dict) else None
        headers = self._normalize_mapping(request_cfg.get("headers"))
        allow_redirects = bool(request_cfg.get("allow_redirects", True))
        session = self._session(url)

        try:
            response = session.request(
                method=method,
                url=url,
                params=params,
                data=data,
                json=json_body,
                headers=headers or None,
                timeout=timeout,
                allow_redirects=allow_redirects,
            )
        except requests.Timeout:
            return {
                "observations": [],
                "stdout": "",
                "stderr": f"http timeout after {timeout}s",
                "exit_code": 124,
                "runner": "builtin",
            }
        except requests.RequestException as exc:
            return {
                "observations": [],
                "stdout": "",
                "stderr": str(exc),
                "exit_code": 1,
                "runner": "builtin",
            }

        observations = self._extract_observations(target=target, request_cfg=request_cfg, response=response)
        title = next((item["value"][6:] for item in observations if item.get("type") == "service" and str(item.get("value", "")).startswith("title:")), "")
        stdout_lines = [
            f"URL: {response.url}",
            f"Status: {response.status_code}",
        ]
        if title:
            stdout_lines.append(f"Title: {title}")
        stdout_lines.append("Body:")
        stdout_lines.append((response.text or "")[:2000])
        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }

    def _run_sequence(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        target = str(step.get("target", ""))
        timeout = int(step.get("timeout_sec", 60))
        base_url = self._build_url(target, {"method": "GET", "path": "/"})
        session = self._session(base_url)
        observations: list[dict[str, Any]] = []
        stdout_chunks: list[str] = []
        for item in request_cfg.get("sequence", [])[:10]:
            if not isinstance(item, dict):
                continue
            method = str(item.get("method", "GET")).upper()
            url = self._build_url(target, item)
            try:
                response = session.request(
                    method=method,
                    url=url,
                    params=self._normalize_mapping(item.get("params")),
                    data=self._normalize_body(item.get("data")),
                    json=item.get("json") if isinstance(item.get("json"), dict) else None,
                    headers=self._normalize_mapping(item.get("headers")) or None,
                    timeout=timeout,
                    allow_redirects=bool(item.get("allow_redirects", True)),
                )
            except requests.Timeout:
                return {"observations": observations, "stdout": "\n\n".join(stdout_chunks), "stderr": f"http sequence timeout after {timeout}s", "exit_code": 124, "runner": "builtin"}
            except requests.RequestException as exc:
                return {"observations": observations, "stdout": "\n\n".join(stdout_chunks), "stderr": str(exc), "exit_code": 1, "runner": "builtin"}
            observations.extend(self._extract_observations(target=target, request_cfg=item, response=response))
            stdout_chunks.append(self._http_like_output(response))
        return {
            "observations": self._dedupe_observations(observations),
            "stdout": "\n\n".join(stdout_chunks),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }
