from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import importlib
import json
import queue
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse

import requests

from sage.core.deterministic import endpoint_observations, extract_endpoints_from_text
from sage.core.diff_scorer import ResponseSnapshot, boolean_oracle, diff_signals
from sage.core.oob_payloads import family_payload
from sage.core import probe_scorer
from sage.core import authz_scorer
from sage.core.identity import ANONYMOUS, Identity
from sage.core.scope_guard import ScopeGuard
from sage.execution import signal_packs
from sage.execution.signal_packs import api_exposure, ctf_wargame, generic_web, http_hygiene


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
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    max_redirects: int = 10
    # Operator-provided identities for the access-control channel. Held here (never in steps
    # or evidence) so session tokens are not persisted. Empty => authz_probe is a no-op.
    identities: list[Identity] = field(default_factory=list)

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
    def _scope_allowlist(step: dict) -> list[str]:
        raw = step.get("scope_allowlist", [])
        if isinstance(raw, str):
            return [raw] if raw.strip() else []
        if isinstance(raw, list):
            return [str(item).strip() for item in raw if str(item).strip()]
        return []

    @staticmethod
    def _scope_denied_result(url: str, *, detail: str = "request") -> dict:
        return {
            "observations": [],
            "stdout": "",
            "stderr": f"{detail} out of scope: {url}",
            "exit_code": 403,
            "runner": "builtin",
        }

    def _scope_denial(self, url: str, allowlist: list[str], *, detail: str = "request") -> dict | None:
        if not allowlist or self.scope_guard.allow(target=url, allowlist=allowlist):
            return None
        return self._scope_denied_result(url, detail=detail)

    def _request_with_scope(
        self,
        session: requests.Session,
        *,
        method: str,
        url: str,
        params: dict[str, Any],
        data: Any,
        json_body: dict[str, Any] | None,
        headers: dict[str, Any],
        timeout: int,
        allow_redirects: bool,
        allowlist: list[str],
    ) -> tuple[requests.Response | None, dict | None]:
        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return None, denial

        current_url = url
        current_method = method
        current_params = params
        current_data = data
        current_json = json_body
        for redirect_count in range(self.max_redirects + 1):
            response = session.request(
                method=current_method,
                url=current_url,
                params=current_params,
                data=current_data,
                json=current_json,
                headers=headers or None,
                timeout=timeout,
                allow_redirects=False,
            )
            if not allow_redirects:
                return response, None
            if response.status_code not in {301, 302, 303, 307, 308}:
                return response, None
            location = response.headers.get("Location")
            if not location:
                return response, None
            next_url = urljoin(response.url or current_url, location)
            denial = self._scope_denial(next_url, allowlist, detail="redirect")
            if denial is not None:
                denial["stdout"] = f"Blocked redirect: {response.url or current_url} -> {next_url}"
                return None, denial
            if redirect_count >= self.max_redirects:
                return None, {
                    "observations": [],
                    "stdout": "",
                    "stderr": f"too many redirects after {self.max_redirects}",
                    "exit_code": 1,
                    "runner": "builtin",
                }
            if response.status_code == 303 or (
                response.status_code in {301, 302} and current_method not in {"GET", "HEAD"}
            ):
                current_method = "GET"
                current_params = {}
                current_data = None
                current_json = None
            current_url = next_url
        return None, {
            "observations": [],
            "stdout": "",
            "stderr": f"too many redirects after {self.max_redirects}",
            "exit_code": 1,
            "runner": "builtin",
        }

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

    @staticmethod
    def _cookie_flags(response: requests.Response) -> list[dict[str, Any]]:
        """Extract per-cookie security flags (httponly/secure/samesite) set by this response."""
        flags: list[dict[str, Any]] = []
        for cookie in getattr(response, "cookies", None) or []:
            httponly = cookie.has_nonstandard_attr("HttpOnly") or cookie.has_nonstandard_attr("httponly")
            samesite = cookie.get_nonstandard_attr("SameSite") or cookie.get_nonstandard_attr("samesite") or ""
            flags.append(
                {
                    "name": cookie.name,
                    "secure": bool(cookie.secure),
                    "httponly": bool(httponly),
                    "samesite": samesite,
                }
            )
        return flags

    def _extract_observations(
        self,
        target: str,
        request_cfg: dict[str, Any],
        response: requests.Response,
        packs: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        active_packs = set(packs) if packs else set(signal_packs.ALL_PACKS)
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
        if "generic_web" in active_packs:
            observations.extend(generic_web.marker_execution_hints(request_values, body))
        if "__schema" in lowered_body or '"query"' in lowered_body and "graphql" in lowered_body:
            observations.append({"type": "api_finding", "value": "graphql_response_hint", "confidence": 0.76})
        if any(token in lowered_body for token in ("csrf", "csrf_token", "_token")):
            observations.append({"type": "security_control", "value": "csrf_token_present", "confidence": 0.72})
        if response.status_code in {401, 403}:
            observations.append({"type": "auth_signal", "value": str(response.status_code), "confidence": 0.78})
        if response.status_code >= 500:
            observations.append({"type": "vuln", "value": "server_error_from_input", "confidence": 0.78})

        if "ctf_wargame" in active_packs:
            observations.extend(ctf_wargame.impact_hints(body))
        if "generic_web" in active_packs:
            observations.extend(generic_web.impact_hints(body, content_type=content_type))
        if "api_exposure" in active_packs:
            observations.extend(api_exposure.json_exposure_hints(response_url, content_type, body))
        if "http_hygiene" in active_packs:
            is_html = "html" in (content_type or "").lower()
            is_https = urlparse(response_url).scheme == "https"
            observations.extend(
                http_hygiene.header_hints(
                    dict(response.headers), is_html=is_html, is_https=is_https, status=response.status_code
                )
            )
            observations.extend(http_hygiene.cookie_hints(self._cookie_flags(response), is_https=is_https))
            observations.extend(http_hygiene.secret_leak_hints(body))
            observations.extend(http_hygiene.exposed_content_hints(response_url, body, content_type))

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
    def _http_like_output(response: requests.Response, body_override: str | None = None) -> str:
        status_line = f"HTTP/1.1 {response.status_code} {getattr(response, 'reason', '') or ''}".rstrip()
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
                    allow_redirects=False,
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
        allowlist = self._scope_allowlist(step)
        denial = self._scope_denial(target, allowlist)
        if denial is not None:
            return denial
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
                    denial = self._scope_denial(post_url, allowlist)
                    if denial is not None:
                        return denial
                    rpc_response = requests.post(
                        post_url,
                        json=payload,
                        headers=common_headers,
                        timeout=timeout,
                        allow_redirects=False,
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
                headers=common_headers,
                json=payload,
                timeout=timeout,
                allow_redirects=False,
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
        if builtin_kind == "differential_probe":
            return self._run_differential_probe(step=step, request_cfg=request_cfg)
        if builtin_kind == "oob_probe":
            return self._run_oob_probe(step=step, request_cfg=request_cfg)
        if builtin_kind == "misconfig_probe":
            return self._run_misconfig_probe(step=step, request_cfg=request_cfg)
        if builtin_kind == "authz_probe":
            return self._run_authz_probe(step=step, request_cfg=request_cfg)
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
        allowlist = self._scope_allowlist(step)
        session = self._session(url)

        try:
            response, denial = self._request_with_scope(
                session,
                method=method,
                url=url,
                params=params,
                data=data,
                json_body=json_body,
                headers=headers,
                timeout=timeout,
                allow_redirects=allow_redirects,
                allowlist=allowlist,
            )
            if denial is not None:
                return denial
            if response is None:
                raise requests.RequestException("http request did not return a response")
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

        observations = self._extract_observations(target=target, request_cfg=request_cfg, response=response, packs=step.get("signal_packs"))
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
        allowlist = self._scope_allowlist(step)
        observations: list[dict[str, Any]] = []
        stdout_chunks: list[str] = []
        sequence_items = [item for item in request_cfg.get("sequence", [])[:10] if isinstance(item, dict)]
        for item in sequence_items:
            denial = self._scope_denial(self._build_url(target, item), allowlist)
            if denial is not None:
                return denial
        for item in sequence_items:
            method = str(item.get("method", "GET")).upper()
            url = self._build_url(target, item)
            try:
                response, denial = self._request_with_scope(
                    session,
                    method=method,
                    url=url,
                    params=self._normalize_mapping(item.get("params")),
                    data=self._normalize_body(item.get("data")),
                    json_body=item.get("json") if isinstance(item.get("json"), dict) else None,
                    headers=self._normalize_mapping(item.get("headers")),
                    timeout=timeout,
                    allow_redirects=bool(item.get("allow_redirects", True)),
                    allowlist=allowlist,
                )
                if denial is not None:
                    return denial
                if response is None:
                    raise requests.RequestException("http sequence step did not return a response")
            except requests.Timeout:
                return {"observations": observations, "stdout": "\n\n".join(stdout_chunks), "stderr": f"http sequence timeout after {timeout}s", "exit_code": 124, "runner": "builtin"}
            except requests.RequestException as exc:
                return {"observations": observations, "stdout": "\n\n".join(stdout_chunks), "stderr": str(exc), "exit_code": 1, "runner": "builtin"}
            observations.extend(self._extract_observations(target=target, request_cfg=item, response=response, packs=step.get("signal_packs")))
            stdout_chunks.append(self._http_like_output(response))
        return {
            "observations": self._dedupe_observations(observations),
            "stdout": "\n\n".join(stdout_chunks),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }

    @staticmethod
    def _diff_findings_to_observations(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Collapse differential findings to one observation per vuln class (highest tier)."""
        rank = {"suspected": 0, "likely": 1, "confirmed": 2}
        best: dict[str, dict[str, Any]] = {}
        for finding in findings:
            vuln_class = str(finding.get("vuln_class", ""))
            if not vuln_class:
                continue
            current = best.get(vuln_class)
            key = (rank.get(str(finding.get("status", "")), 0), float(finding.get("confidence", 0.0)))
            if current is None or key > current["_key"]:
                best[vuln_class] = {**finding, "_key": key}
        observations: list[dict[str, Any]] = []
        for vuln_class, finding in best.items():
            observations.append(
                {
                    "type": "diff_finding",
                    "value": vuln_class,
                    "confidence": float(finding.get("confidence", 0.0)),
                    "status": str(finding.get("status", "")),
                    "rationale": str(finding.get("rationale", "")),
                    "signals": list(finding.get("signals", []) or []),
                }
            )
        return observations

    def _run_differential_probe(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        """Active differential probe: send a benign baseline and one or more crafted requests,
        then score the response differences with the deterministic diff engine.

        params: ``param`` (name to inject), ``location`` (query|data), ``baseline_value``,
        ``payloads`` (list of crafted values), optional ``boolean`` ({true, false}) oracle,
        optional ``marker`` for reflection detection, ``method``.
        """
        target = str(step.get("target", ""))
        timeout = int(step.get("timeout_sec", 60))
        method = str(request_cfg.get("method", "GET")).upper()
        param = str(request_cfg.get("param", "") or "")
        location = str(request_cfg.get("location", "query")).lower()
        baseline_value = str(request_cfg.get("baseline_value", "1"))
        payloads = [str(p) for p in (request_cfg.get("payloads", []) or [])][:8]
        marker = request_cfg.get("marker")
        marker = str(marker) if marker else None
        url = self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)
        session = self._session(url)

        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial

        def send(value: str) -> tuple[requests.Response | None, dict | None, float]:
            params: dict[str, Any] = {}
            data: Any = None
            if param:
                if location == "data":
                    data = {param: value}
                else:
                    params = {param: value}
            start = time.perf_counter()
            try:
                response, denial = self._request_with_scope(
                    session,
                    method=method,
                    url=url,
                    params=params,
                    data=data,
                    json_body=None,
                    headers={},
                    timeout=timeout,
                    allow_redirects=True,
                    allowlist=allowlist,
                )
            except (requests.Timeout, requests.RequestException) as exc:
                return None, {"error": str(exc)}, (time.perf_counter() - start) * 1000.0
            return response, denial, (time.perf_counter() - start) * 1000.0

        base_resp, base_denial, base_ms = send(baseline_value)
        if base_denial is not None and "stderr" in base_denial:
            return base_denial
        if base_resp is None:
            return {"observations": [], "stdout": "", "stderr": "baseline request failed", "exit_code": 1, "runner": "builtin"}
        baseline = ResponseSnapshot(status=base_resp.status_code, body=base_resp.text or "", elapsed_ms=base_ms)

        findings: list[dict[str, Any]] = []
        stdout_lines = [f"baseline {param}={baseline_value!r} -> {baseline.status} ({base_ms:.0f}ms, {baseline.length}b)"]
        for payload in payloads:
            resp, denial, ms = send(payload)
            if denial is not None and "stderr" in denial:
                return denial
            if resp is None:
                stdout_lines.append(f"test {param}={payload!r} -> (no response)")
                continue
            test = ResponseSnapshot(status=resp.status_code, body=resp.text or "", elapsed_ms=ms)
            pair = diff_signals(baseline, test, marker=marker)
            findings.extend(pair)
            stdout_lines.append(f"test {param}={payload!r} -> {test.status} ({ms:.0f}ms, {test.length}b) diff={[f['vuln_class'] for f in pair]}")

        boolean = request_cfg.get("boolean")
        if isinstance(boolean, dict) and boolean.get("true") is not None and boolean.get("false") is not None:
            true_resp, d_true, _ = send(str(boolean["true"]))
            false_resp, d_false, _ = send(str(boolean["false"]))
            if true_resp is not None and false_resp is not None and d_true is None and d_false is None:
                true_snap = ResponseSnapshot(status=true_resp.status_code, body=true_resp.text or "")
                false_snap = ResponseSnapshot(status=false_resp.status_code, body=false_resp.text or "")
                oracle = boolean_oracle(baseline, true_snap, false_snap)
                findings.extend(oracle)
                stdout_lines.append(f"boolean oracle -> {[f['vuln_class'] for f in oracle]}")

        observations = self._diff_findings_to_observations(findings)
        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }

    def _run_oob_probe(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        """Out-of-band probe: inject callback URLs (SSRF/RCE/SQLi/XXE) carrying a unique token
        into a parameter and fire them at the target. No verdict is drawn from the response —
        the response is silent for blind bugs. Instead each sent token is recorded as an
        ``oob_probe`` observation; the orchestrator correlates it against listener callbacks
        at finalize to confirm the finding.

        params: ``param``, ``location`` (query|data), ``baseline_value``, ``families``
        (list of ssrf|rce|sqli|xxe). ``oob_base_url`` is injected per-step by the executor.
        """
        base_url = str(step.get("oob_base_url", "") or "").rstrip("/")
        if not base_url:
            return {"observations": [], "stdout": "oob probe skipped: no collaborator listener", "stderr": "", "exit_code": 0, "runner": "builtin"}

        target = str(step.get("target", ""))
        timeout = int(step.get("timeout_sec", 60))
        method = str(request_cfg.get("method", "GET")).upper()
        param = str(request_cfg.get("param", "") or "")
        location = str(request_cfg.get("location", "query")).lower()
        base_value = str(request_cfg.get("baseline_value", "1"))
        families = [str(f).lower() for f in (request_cfg.get("families", []) or [])][:4]
        url = self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)
        session = self._session(url)

        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial

        observations: list[dict[str, Any]] = []
        stdout_lines: list[str] = [f"oob collaborator {base_url} target {url} param={param!r}"]
        for family in families:
            token = secrets.token_hex(8)
            callback_url = f"{base_url}/oob/{family}/{token}"
            value = family_payload(family, base_value, callback_url)
            if value is None:
                continue
            params: dict[str, Any] = {}
            data: Any = None
            if param:
                if location == "data":
                    data = {param: value}
                else:
                    params = {param: value}
            denial = None
            try:
                _, denial = self._request_with_scope(
                    session,
                    method=method,
                    url=url,
                    params=params,
                    data=data,
                    json_body=None,
                    headers={},
                    timeout=timeout,
                    allow_redirects=True,
                    allowlist=allowlist,
                )
            except (requests.Timeout, requests.RequestException) as exc:
                # Still record the probe: a callback can arrive even if our socket errored.
                stdout_lines.append(f"{family}: send failed ({exc})")
            if denial is not None and "stderr" in denial:
                return denial
            observations.append(
                {
                    "type": "oob_probe",
                    "value": f"{family}:{param}",
                    "token": token,
                    "family": family,
                    "param": param,
                    "callback_url": callback_url,
                }
            )
            stdout_lines.append(f"{family}: injected token {token} via {param}")

        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }

    def _run_misconfig_probe(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        """Deterministic header/redirect misconfiguration probe.

        Runs (by default) three zero-false-positive checks by reading a specific response
        signal: Open Redirect (Location -> off-site marker), CORS (reflected Origin), and
        CRLF/header injection (injected header appears in the response). No body diffing.

        params: ``param``, ``location`` (query|data), ``baseline_value``, ``method``,
        optional ``checks`` (subset of open_redirect|cors|crlf).
        """
        target = str(step.get("target", ""))
        timeout = int(step.get("timeout_sec", 60))
        method = str(request_cfg.get("method", "GET")).upper()
        param = str(request_cfg.get("param", "") or "")
        location = str(request_cfg.get("location", "query")).lower()
        base_value = str(request_cfg.get("baseline_value", "1"))
        checks = [str(c).lower() for c in (request_cfg.get("checks") or ["open_redirect", "cors", "crlf", "host_header"])]
        url = self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)
        session = self._session(url)

        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial

        def send(value: str | None, extra_headers: dict[str, str], allow_redirects: bool):
            params: dict[str, Any] = {}
            data: Any = None
            if value is not None and param:
                if location == "data":
                    data = {param: value}
                else:
                    params = {param: value}
            try:
                return self._request_with_scope(
                    session,
                    method=method,
                    url=url,
                    params=params,
                    data=data,
                    json_body=None,
                    headers=extra_headers,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    allowlist=allowlist,
                )
            except (requests.Timeout, requests.RequestException) as exc:
                return None, {"error": str(exc)}

        findings: list[dict[str, Any]] = []
        stdout_lines: list[str] = [f"misconfig probe target {url} param={param!r} checks={checks}"]

        if "open_redirect" in checks and param:
            resp, denial = send(probe_scorer.OPEN_REDIRECT_MARKER, {}, allow_redirects=False)
            if denial is not None and "stderr" in denial:
                return denial
            if resp is not None:
                loc = resp.headers.get("Location", "")
                finding = probe_scorer.open_redirect_signal(resp.status_code, loc)
                stdout_lines.append(f"open_redirect: {resp.status_code} Location={loc!r} -> {'HIT' if finding else 'no'}")
                if finding:
                    findings.append(finding)

        if "cors" in checks:
            resp, denial = send(None, {"Origin": probe_scorer.CORS_ORIGIN}, allow_redirects=True)
            if denial is not None and "stderr" in denial:
                return denial
            if resp is not None:
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "")
                finding = probe_scorer.cors_signal(probe_scorer.CORS_ORIGIN, acao, acac)
                stdout_lines.append(f"cors: ACAO={acao!r} ACAC={acac!r} -> {'HIT' if finding else 'no'}")
                if finding:
                    findings.append(finding)

        if "crlf" in checks and param:
            resp, denial = send(base_value + probe_scorer.CRLF_PAYLOAD_SUFFIX, {}, allow_redirects=False)
            if denial is not None and "stderr" in denial:
                return denial
            if resp is not None:
                finding = probe_scorer.crlf_signal(dict(resp.headers))
                stdout_lines.append(f"crlf: injected_header_present={'yes' if finding else 'no'}")
                if finding:
                    findings.append(finding)

        if "host_header" in checks:
            resp, denial = send(None, {"Host": probe_scorer.HOST_HEADER_MARKER}, allow_redirects=False)
            if denial is not None and "stderr" in denial:
                return denial
            if resp is not None:
                finding = probe_scorer.host_header_signal(resp.text or "", resp.headers.get("Location", ""))
                stdout_lines.append(f"host_header: reflected={'yes' if finding else 'no'}")
                if finding:
                    findings.append(finding)

        observations = self._diff_findings_to_observations(findings)
        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }

    _ID_PARAM_NAMES = {
        "id", "uid", "idx", "no", "num", "pid", "oid", "order", "orderid", "doc", "docid",
        "document", "documentid", "account", "accountid", "user", "userid", "file", "object",
    }

    def _has_id_param(self, url: str) -> bool:
        for key, _ in parse_qsl(urlparse(url).query, keep_blank_values=True):
            lowered = key.lower()
            if lowered in self._ID_PARAM_NAMES or lowered.endswith("_id") or lowered.endswith("id"):
                return True
        return False

    def _run_authz_probe(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        """Access-control probe: replay the same request under each configured identity plus
        anonymous, and score the differential for broken access control / IDOR.

        Credentials come from ``self.identities`` (never from the step), so session tokens are
        not persisted. No-op when no identities are configured. params: ``method``, ``url``.
        """
        if not self.identities:
            return {"observations": [], "stdout": "authz probe skipped: no identities configured", "stderr": "", "exit_code": 0, "runner": "builtin"}

        target = str(step.get("target", ""))
        timeout = int(step.get("timeout_sec", 60))
        method = str(request_cfg.get("method", "GET")).upper()
        url = self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)

        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial

        def replay(identity: Identity | None) -> ResponseSnapshot | None:
            session = requests.Session()
            headers: dict[str, str] = {}
            if identity is not None:
                for cookie_name, cookie_value in identity.cookies.items():
                    session.cookies.set(cookie_name, cookie_value)
                headers = dict(identity.headers)
            try:
                response, denied = self._request_with_scope(
                    session,
                    method=method,
                    url=url,
                    params={},
                    data=None,
                    json_body=None,
                    headers=headers,
                    timeout=timeout,
                    allow_redirects=True,
                    allowlist=allowlist,
                )
            except (requests.Timeout, requests.RequestException):
                return None
            finally:
                session.close()
            if denied is not None or response is None:
                return None
            return ResponseSnapshot(status=response.status_code, body=response.text or "")

        responses: dict[str, ResponseSnapshot] = {}
        stdout_lines = [f"authz probe {url} identities={[i.name for i in self.identities]}+anonymous"]
        for identity in self.identities:
            snap = replay(identity)
            if snap is not None:
                responses[identity.name] = snap
                stdout_lines.append(f"{identity.name}: {snap.status} ({snap.length}b)")
        anon_snap = replay(None)
        if anon_snap is not None:
            responses[ANONYMOUS] = anon_snap
            stdout_lines.append(f"{ANONYMOUS}: {anon_snap.status} ({anon_snap.length}b)")

        findings = authz_scorer.score_access(responses, has_id_param=self._has_id_param(url))
        stdout_lines.append(f"findings: {[f['vuln_class'] for f in findings]}")
        observations = self._diff_findings_to_observations(findings)
        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }
