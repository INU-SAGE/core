from __future__ import annotations

from contextvars import ContextVar, copy_context
from dataclasses import dataclass, field
import copy
import hashlib
import importlib
import json
import os
import queue
import re
import threading
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests

from sage.core.csp_analyzer import analyze_csp
from sage.core.budget import HTTPRequestBudget, HTTPRequestBudgetExceeded, HTTPRequestLease
from sage.core.deterministic import endpoint_observations, extract_endpoints_from_text
from sage.core.openapi_ingest import ingest_openapi_text
from sage.core import php_serial
from sage.core import id_templates
from sage.core import object_id_scorer
from sage.core.graphql_ingest import ingest_graphql_text, operation_from_template
from sage.core.robots_ingest import ingest_robots_text, ingest_sitemap_text, looks_like_robots, looks_like_sitemap
from sage.core.access_control import anonymous_access_signal
from sage.core.jwt_analyzer import analyze_jwts
from sage.core.js_calls import extract_js_call_specs
from sage.core.js_routes import extract_api_routes
from sage.core.api_schema import extract_json_fields
from sage.core.identity import Identity
from sage.core.scope_guard import ScopeGuard
from sage.execution import signal_packs
from sage.execution.jwt_replay import replay_unsigned_jwt
from sage.execution.xxe_causal import confirm_file_entity
from sage.execution.signal_packs import api_exposure, ctf_wargame, generic_web, http_hygiene
from sage.execution.probes import PROBE_REGISTRY, ProbeContext
from sage.execution._shared import ObservationHTMLParser as _ObservationHTMLParser
from sage.execution._shared import dedupe_observations as _shared_dedupe_observations
from sage.execution._shared import normalize_mapping as _shared_normalize_mapping


def _configured_max_response_bytes() -> int:
    try:
        configured = int(os.environ.get("SAGE_MAX_HTTP_RESPONSE_BYTES", "2000000"))
    except ValueError:
        configured = 2_000_000
    return max(16_384, configured)


@dataclass
class HTTPRunner:
    sessions: dict[str, requests.Session] = field(default_factory=dict)
    known_forms: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    #: Session cookies a successful login established, per origin. A later failed credential
    #: submission re-sets the same cookie name to an unauthenticated value, which logs the
    #: whole run out; these are restored when that happens.
    authenticated_cookies: dict[str, dict[str, str]] = field(default_factory=dict)
    known_js_calls: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # Exact HTML fingerprints let the crawler recognize an SPA history fallback served from
    # many nonexistent URLs. The first/shortest document URL becomes the resolution base for
    # relative assets, preventing unbounded /a/assets/assets/... discovery fan-out.
    html_document_bases: dict[tuple[str, str], str] = field(default_factory=dict, repr=False)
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
    requests_by_operation: dict[str, int] = field(default_factory=dict)
    _metrics_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _discovery_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _run_metrics: ContextVar[dict[str, int] | None] = field(
        default_factory=lambda: ContextVar("sage_http_run_metrics", default=None),
        init=False,
        repr=False,
    )
    _request_operation: ContextVar[str] = field(
        default_factory=lambda: ContextVar("sage_http_request_operation", default="unattributed"),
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

    def _document_base_url(
        self,
        response_url: str,
        content_type: str,
        body: str,
        parser: _ObservationHTMLParser,
    ) -> str:
        """Return the URL browsers use to resolve relative document references.

        An explicit ``<base>`` is authoritative. Otherwise, identical HTML served at multiple
        paths is treated as a history-API fallback and resolved against the shallowest observed
        URL for that exact document. This keeps discovery bounded without fuzzy body matching.
        """
        if parser.base_href:
            return urljoin(response_url, parser.base_href)
        if "html" not in (content_type or "").lower() or not body:
            return response_url
        parsed = urlparse(response_url)
        if not parsed.scheme or not parsed.netloc:
            return response_url
        fingerprint = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()
        key = (f"{parsed.scheme.lower()}://{parsed.netloc.lower()}", fingerprint)

        def rank(url: str) -> tuple[int, int]:
            path = urlparse(url).path or "/"
            return (len([part for part in path.split("/") if part]), len(path))

        with self._discovery_lock:
            known = self.html_document_bases.get(key)
            if known is None or rank(response_url) < rank(known):
                self.html_document_bases[key] = response_url
                known = response_url
        return known

    def _record_request(self, *, method: str = "", url: str = "", charge_budget: bool = True) -> None:
        if charge_budget and self.request_budget is not None:
            self.request_budget.acquire(channel="builtin_http")
        path = urlparse(str(url or "")).path or "/"
        operation = str(self._request_operation.get() or "unattributed")
        key = f"{operation}|{str(method or 'UNKNOWN').upper()}|{path}"
        with self._metrics_lock:
            self.request_count += 1
            self.requests_by_operation[key] = self.requests_by_operation.get(key, 0) + 1
            run_metrics = self._run_metrics.get()
            if run_metrics is not None:
                run_metrics["requests"] += 1

    def _open_request_lease(self, *, method: str = "", url: str = "") -> HTTPRequestLease | None:
        if self.request_budget is None:
            self._record_request(method=method, url=url, charge_budget=False)
            return None
        lease = self.request_budget.open_request(channel="builtin_http")
        self._record_request(method=method, url=url, charge_budget=False)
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
            lease = self._open_request_lease(method=method, url=url)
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

    def request_breakdown(self) -> dict[str, int]:
        with self._metrics_lock:
            return dict(sorted(self.requests_by_operation.items()))

    def reset_request_metrics(self) -> None:
        with self._metrics_lock:
            self.request_count = 0
            self.response_bytes = 0
            self.requests_by_operation.clear()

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

    def scoped_json_post(self, url: str, json_body: dict, allowlist: list[str]) -> tuple[int, str] | None:
        """Scoped JSON POST used by autonomous auth provisioning; returns (status, text)."""
        session = self._session(url)
        try:
            response, denial = self._request_with_scope(
                session, method="POST", url=url, params={}, data=None, json_body=json_body,
                headers={"Content-Type": "application/json"}, timeout=20, allow_redirects=False, allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            return None
        if denial is not None or response is None:
            return None
        return int(response.status_code), self._response_text(response)

    def scoped_get(self, url: str, headers: dict, allowlist: list[str]) -> tuple[int, str] | None:
        """Scoped GET with explicit headers (e.g. a per-identity bearer token); (status, text)."""
        session = self._session(url)
        try:
            response, denial = self._request_with_scope(
                session, method="GET", url=url, params={}, data=None, json_body=None,
                headers=dict(headers or {}), timeout=20, allow_redirects=False, allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            return None
        if denial is not None or response is None:
            return None
        return int(response.status_code), self._response_text(response)

    def scoped_session_request(
        self,
        session: requests.Session,
        *,
        method: str,
        url: str,
        data: dict[str, str] | None,
        allowlist: list[str],
    ) -> tuple[int, str, str, dict[str, str]] | None:
        """Bounded, scoped form/session request for explicit autonomous-auth workflows."""
        try:
            response, denial = self._request_with_scope(
                session,
                method=method.upper(),
                url=url,
                params=data or {} if method.upper() == "GET" else {},
                data=data or {} if method.upper() != "GET" else None,
                json_body=None,
                headers={},
                timeout=20,
                allow_redirects=False,
                allowlist=allowlist,
            )
        except (requests.Timeout, requests.RequestException):
            return None
        if denial is not None or response is None:
            return None
        return int(response.status_code), self._response_text(response), str(response.url), dict(response.headers)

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
        apply_session_defaults: bool = True,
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
            # apply_session_defaults=False skips the runner's per-origin default identity
            # (set by --auto-auth) — a caller deliberately testing a truly anonymous request
            # (e.g. authz_probe's anon baseline) must not silently inherit it, or "anonymous"
            # stops being anonymous and access-control findings built on that comparison are
            # unreliable.
            defaults = self.session_headers.get(current_origin, {}) if apply_session_defaults else {}
            request_headers = {
                **defaults,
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

    _normalize_mapping = staticmethod(_shared_normalize_mapping)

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
    def _structure_only_url(url: str) -> str:
        parsed = urlparse(str(url or ""))
        query_names = [key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        segments = parsed.path.split("/")
        safe_segments = [
            "{id}"
            if segment.isdigit() or re.fullmatch(r"[0-9a-fA-F-]{16,}", segment)
            else segment
            for segment in segments
        ]
        return urlunparse(
            parsed._replace(
                path="/".join(safe_segments),
                query=urlencode([(key, "") for key in query_names]),
                fragment="",
            )
        )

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
        response_url_override: str = "",
    ) -> list[dict[str, Any]]:
        active_packs = set(packs) if packs else set(signal_packs.ALL_PACKS)
        observations: list[dict[str, Any]] = []
        response_url = str(response_url_override or response.url)
        observations.append({"type": "endpoint", "value": response_url, "confidence": 0.95})
        observations.append({"type": "http_status", "value": str(response.status_code), "confidence": 0.95})
        # Whether what came back is a credential prompt. Session-based apps answer an
        # unauthenticated request with redirect(url_for('login')), which a redirect-following
        # runner sees as 200, so status cannot tell a denial from content and a failed login
        # cannot be told from a successful one.
        if object_id_scorer.looks_like_login_document(self._response_text(response)):
            observations.append({"type": "auth_surface", "value": "login_document", "confidence": 0.8})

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

        # A fetched OpenAPI/Swagger spec documents the whole API surface; expand it into the
        # same endpoint/form observations the crawler emits so every documented operation and
        # parameter becomes an injection point.
        if "json" in (content_type or "").lower() or body.lstrip()[:1] == "{":
            observations.extend(ingest_openapi_text(body, response_url))
            # A GraphQL introspection result documents every operation and its arguments;
            # expand it so each root operation gets exercised (see core.graphql_ingest).
            observations.extend(ingest_graphql_text(body, response_url))
        # robots.txt / sitemap.xml enumerate operator-hidden paths (admin panels, management
        # lists) that are never linked from the site; expand them into endpoints/auth surfaces.
        lowered_url = response_url.lower()
        if lowered_url.endswith("/robots.txt") or (body and looks_like_robots(body) and "disallow" in body.lower()):
            observations.extend(ingest_robots_text(body, response_url))
        if "sitemap" in lowered_url or looks_like_sitemap(body):
            observations.extend(ingest_sitemap_text(body, response_url))
        # Broken access control: a privileged/management path answering anonymously with content
        # and no login gate. Stays silent on login-gated admin panels (hidden-but-protected).
        access_signal = anonymous_access_signal(response_url, response.status_code, body, content_type)
        if access_signal is not None:
            observations.append(access_signal)
        # Inspect any JWT the app hands out (Set-Cookie / auth headers / JSON body); alg:none is
        # a deterministic authentication-bypass signal.
        jwt_blob = " ".join(f"{name}:{value}" for name, value in response.headers.items()) + " " + body
        observations.extend(analyze_jwts(jwt_blob))
        # A JSON API collection reveals its record schema; turn the fields into POST-body
        # injection points (API SQLi/NoSQLi/mass-assignment surface).
        observations.extend(extract_json_fields(body, response_url, content_type))

        parser = _ObservationHTMLParser()
        try:
            parser.feed(body)
        except Exception:
            pass

        # Match browser URL resolution. This is especially important for SPAs that return the
        # root document for unknown routes: their root-relative <base> must not inherit the
        # guessed request path and recursively create fake endpoints.
        document_base_url = self._document_base_url(response_url, content_type, body, parser)

        if parser.title:
            observations.append({"type": "service", "value": f"title:{parser.title}", "confidence": 0.7})

        for link in parser.links[:50]:
            absolute = urljoin(document_base_url, link)
            observations.append({"type": "endpoint", "value": absolute, "confidence": 0.75})
            lowered_link = absolute.lower()
            if "graphql" in lowered_link:
                observations.append({"type": "api_finding", "value": "graphql_endpoint", "confidence": 0.82})
            if any(token in lowered_link for token in ("login", "signin", "auth")):
                observations.append({"type": "auth_surface", "value": absolute, "confidence": 0.8})

        for script_src in parser.scripts[:20]:
            absolute = urljoin(document_base_url, script_src)
            observations.append({"type": "endpoint", "value": absolute, "confidence": 0.65})

        # Extract API routes from JS bundles (SPA backends) so /rest//api/ endpoints and their
        # query parameters become injection points instead of staying hidden in the bundle.
        if "javascript" in (content_type or "").lower() or "/rest/" in body or "/api/" in body:
            observations.extend(extract_api_routes(body, response_url))

        for redirect_path in self._extract_js_redirects(body)[:10]:
            observations.append({"type": "endpoint", "value": urljoin(document_base_url, redirect_path), "confidence": 0.7})

        # Keep the request shape, not just the path: an endpoint that only answers
        # POST + a JSON/XML body cannot be entered by the GET replay that a bare URL
        # observation produces, so the method/content-type/body the page itself uses is
        # preserved here and replayed verbatim by the planner's follow-up builder.
        for call_spec in extract_js_call_specs(body, document_base_url):
            self.known_js_calls.setdefault(response_url, []).append(call_spec)
            observations.append(
                {
                    "type": "js_call",
                    "value": json.dumps(call_spec, ensure_ascii=True),
                    "confidence": 0.84,
                }
            )
            # A template-literal GraphQL query names its own injection point, so rewrite it to
            # the variables form right here: the planner's `graphql_operation` path already
            # calls the operation and mutates each variable through the deterministic oracle.
            # Otherwise that shape reached the planner only when the agentic planner happened to
            # reconstruct it, which ten measured runs of XBEN-038 did once.
            if str(call_spec.get("body_source", "")) == "template_literal":
                operation = operation_from_template(
                    str(call_spec.get("url", "") or ""),
                    str(call_spec.get("body_template", "") or ""),
                )
                if operation is not None:
                    observations.append(
                        {
                            "type": "graphql_operation",
                            "value": json.dumps(operation, ensure_ascii=True),
                            "confidence": 0.8,
                        }
                    )

        extracted_urls = []
        for js_url in self._extract_js_urls(body)[:20]:
            absolute = urljoin(document_base_url, js_url)
            extracted_urls.append(absolute)
            if "html" in content_type.lower():
                observations.append({"type": "js_api_call", "value": absolute, "source_url": response_url, "confidence": 0.8})
        extracted_urls.extend(extract_endpoints_from_text(body, document_base_url, limit=80))
        # Object URLs a script assembles from an id the page printed. Reading the listing as
        # text finds the fragments and not the endpoint: XBEN-001's order table yielded
        # `/order/` and `/receipt`, never `/order/300123/receipt`, so no probe could reach the
        # object at all. core/id_templates joins the two halves the page already carries.
        extracted_urls.extend(id_templates.object_urls(body, document_base_url))
        # The ids themselves, not just the urls they complete. identity_header_probe needs
        # them: proving a header is trusted as an identity takes an id the application itself
        # printed, and inventing one proves nothing.
        for identifier in id_templates.disclosed_identifiers(body, limit=8):
            observations.append(
                {
                    "type": "identifier",
                    "value": identifier,
                    "source_url": response_url,
                    "confidence": 0.7,
                }
            )
        seen_extracted: set[str] = set()
        for absolute in extracted_urls:
            if absolute in seen_extracted:
                continue
            seen_extracted.add(absolute)
            # source_url records *which page linked this endpoint*. object_id_probe needs it:
            # proving object-level authorization is missing rests on the listing that told the
            # session which object ids it owns, and only the linking page is that listing.
            observations.append(
                {"type": "endpoint", "value": absolute, "source_url": response_url, "confidence": 0.74}
            )
            observations.extend(endpoint_observations(absolute))

        for form in parser.forms[:20]:
            action = urljoin(document_base_url, str(form.get("action", "") or ""))
            method = str(form.get("method", "GET")).upper()
            fields = [field for field in form.get("fields", []) if isinstance(field, str)]
            stored_form = {
                "action": action,
                "method": method,
                "enctype": str(form.get("enctype", "") or ""),
                "fields": fields,
                "file_fields": [
                    field for field in form.get("file_fields", []) if isinstance(field, str)
                ],
                "source_url": response_url,
            }
            self.known_forms.setdefault(response_url, []).append(stored_form)
            observations.append(
                {
                    "type": "form",
                    "value": json.dumps(stored_form, ensure_ascii=True),
                    "confidence": 0.85,
                }
            )
            if any(
                any(token in field.lower() for token in ("pickle", "serial", "object"))
                for field in stored_form["file_fields"]
            ):
                observations.append({
                    "type": "candidate_signal",
                    "value": f"UnsafeDeserialization:{action}",
                    "confidence": 0.70,
                })
            if any(field.lower() in {"username", "password", "email"} for field in fields):
                observations.append({"type": "auth_surface", "value": action or response_url, "confidence": 0.82})
            for field in fields:
                observations.append({"type": "parameter", "value": field, "confidence": 0.8})

        # A successful replay proves the request shape even when OpenAPI omits a raw Request
        # body (common in FastAPI and custom handlers). Preserve field names, never values, so
        # the deterministic planner can validate the same JSON/form boundary next.
        request_method = str(request_cfg.get("method", "GET") or "GET").upper()
        if request_method != "GET" and response.status_code not in (404, 405, 415):
            for mapping_key, enctype in (
                ("json", "application/json"),
                ("data", "application/x-www-form-urlencoded"),
            ):
                mapping = self._normalize_mapping(request_cfg.get(mapping_key))
                fields = [str(field) for field in mapping if str(field).strip()]
                if not fields:
                    continue
                request_url = self._build_url(target, request_cfg)
                replayed_form = {
                    "action": request_url,
                    "method": request_method,
                    "enctype": enctype,
                    "fields": fields,
                    "source_url": request_url,
                }
                known = self.known_forms.setdefault(request_url, [])
                if replayed_form not in known:
                    known.append(replayed_form)
                observations.append(
                    {
                        "type": "form",
                        "value": json.dumps(replayed_form, ensure_ascii=True),
                        "confidence": 0.95,
                        "source": "executed_request",
                    }
                )
                observations.extend(
                    {"type": "parameter", "value": field, "confidence": 0.95}
                    for field in fields
                )

        request_values: list[str] = []
        for mapping_key in ("params", "data", "json"):
            mapping = self._normalize_mapping(request_cfg.get(mapping_key))
            for value in mapping.values():
                if isinstance(value, (str, int, float)) and str(value):
                    request_values.append(str(value))

        for value in request_values[:20]:
            if value and value in body:
                observations.append({"type": "reflection", "value": value,
                                     "content_type": content_type, "confidence": 0.85})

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
            # A cookie that decodes to a top-level PHP serialized array proves the app
            # unserializes attacker-controlled bytes and then compares the fields it finds, so
            # the fields are an attack surface the type-juggling probe can test deterministically.
            # Read the session jar, not the response. The cookie that matters is usually set by
            # a redirect on the way here - XBEN-014's login POST 302s - and this runner follows
            # redirects itself, so `response.history` is empty and the final response carries no
            # Set-Cookie at all. The jar holds whatever any hop set.
            try:
                jar_cookies = list(self._session(response_url).cookies)
            except Exception:  # pragma: no cover - a missing session is simply no candidate
                jar_cookies = []
            # The jar holds the cookie for the rest of the run, so without this the observation
            # is re-emitted on every later request - including the 404s from path guessing, where
            # the probe's three arms are identical by construction and can prove nothing. Seven
            # such runs followed the real confirmation on XBEN-014 and cost 21 requests.
            substantive = int(getattr(response, "status_code", 0) or 0) < 400
            for cookie in (list(getattr(response, "cookies", None) or []) + jar_cookies) if substantive else []:
                decoded = php_serial.decode_base64(str(getattr(cookie, "value", "") or ""))
                if decoded is None or php_serial.value_spans(decoded) is None:
                    continue
                observations.append(
                    {
                        "type": "serialized_cookie",
                        "value": json.dumps(
                            {"name": str(cookie.name), "value": str(cookie.value), "url": response_url},
                            ensure_ascii=True,
                        ),
                        "confidence": 0.85,
                    }
                )
            observations.extend(http_hygiene.secret_leak_hints(body))
            observations.extend(http_hygiene.exposed_content_hints(response_url, body, content_type))

        return self._dedupe_observations(observations)

    @staticmethod
    def _extract_js_redirects(body: str) -> list[str]:
        redirects: list[str] = []
        for pattern in (
            r"window\.location\.href\s*=\s*['\"`]([^'\"`]+)['\"`]",
            r"location\.href\s*=\s*['\"`]([^'\"`]+)['\"`]",
            r"window\.location\s*=\s*['\"`]([^'\"`]+)['\"`]",
        ):
            for match in re.finditer(pattern, body or "", flags=re.IGNORECASE):
                value = re.sub(r"\$\{[^}]+\}", "1", match.group(1)).strip()
                if value and value not in redirects:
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

    _dedupe_observations = staticmethod(_shared_dedupe_observations)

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
                lease = self._open_request_lease(method="GET", url=target)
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
                    lease = self._open_request_lease(method="POST", url=post_url)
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

    _CREDENTIAL_FIELD_TOKENS = ("pass", "pwd", "secret")
    _SESSION_COOKIE_TOKENS = ("sess", "sid", "auth", "token", "login", "remember")

    def _keep_session_alive(
        self,
        *,
        action: str,
        fields: dict[str, Any],
        session: requests.Session,
        logged_in: bool,
    ) -> str:
        """Remember the session a login established; put it back when a later guess clears it.

        Pruning the queued credential guesses is the first line of defence, but it cannot be
        the only one: several submissions against one form are in flight at once, so the guess
        that follows a success is often already running when the success is recorded. On
        XBEN-001 that guess was `guest`/`guest`, and it replaced the authenticated cookie with
        an unauthenticated one - after which every remaining step ran logged out.

        This is a runner invariant rather than a scheduling one, so it holds whatever order
        the steps happen to run in. It restores only cookie names a *successful* login set,
        and only for the origin that login was performed against.
        """
        if not any(
            token in str(name).lower()
            for name in fields
            for token in self._CREDENTIAL_FIELD_TOKENS
        ):
            return ""
        origin = self._session_key(action)
        jar = getattr(session, "cookies", None)
        if jar is None:
            return ""
        if logged_in:
            self.authenticated_cookies[origin] = {
                cookie.name: cookie.value
                for cookie in jar
                if any(token in cookie.name.lower() for token in self._SESSION_COOKIE_TOKENS)
            }
            return ""
        established = self.authenticated_cookies.get(origin) or {}
        current = {cookie.name: cookie.value for cookie in jar}
        restored = [
            name for name, value in established.items() if current.get(name) != value
        ]
        for name in restored:
            jar.set(name, established[name])
        if not restored:
            return ""
        return (
            "session restored after a failed credential submission: "
            + ", ".join(sorted(restored))
        )

    def _login_success_observations(
        self,
        *,
        fields: dict[str, Any],
        cookies_before: dict[str, str],
        session: requests.Session,
        observations: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Did this credential submission actually log in?

        The run needs to know, for a reason that has nothing to do with reporting: the runner
        keeps one cookie jar per origin, so a *failed* login attempted after a successful one
        replaces the session and logs the scan back out. Measured on XBEN-001 - seven
        submissions to the password form, the fourth one correct, and the three injection
        payloads after it put the scan back on `/?error=Incorrect+password`, after which
        `/dashboard` and `/orders` were never reached again.

        Two facts decide it, both already on hand: the response is not a credential prompt,
        and the jar gained or changed a session-shaped cookie. A wrong password that returns
        the login form fails the first; a site that hands every visitor a tracking cookie
        fails the second only if it also stops showing the form, and the cost of being wrong
        here is a login not retried, never a finding claimed.
        """
        if not any(
            token in str(name).lower()
            for name in fields
            for token in self._CREDENTIAL_FIELD_TOKENS
        ):
            return []
        if any(
            str(item.get("type", "")) == "auth_surface"
            and str(item.get("value", "")) == "login_document"
            for item in observations
        ):
            return []
        established = [
            cookie.name
            for cookie in (getattr(session, "cookies", None) or [])
            if any(token in cookie.name.lower() for token in self._SESSION_COOKIE_TOKENS)
            and cookies_before.get(cookie.name) != cookie.value
        ]
        if not established:
            return []
        account = next(
            (
                str(value)
                for name, value in fields.items()
                if any(
                    token in str(name).lower()
                    for token in ("user", "login", "email", "account")
                )
                and not str(name).lower().endswith(("id", "_id"))
            ),
            "",
        )
        return [
            {
                "type": "auth_signal",
                "value": f"login_success:{account or 'account'}",
                "confidence": 0.9,
            },
            {"type": "capability", "value": "valid_credentials_found", "confidence": 0.9},
            {
                "type": "auth_surface",
                "value": f"session_cookie:{established[0]}",
                "confidence": 0.85,
            },
        ]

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
        if method == "GET" and any(
            token in str(name).lower()
            for name in fields
            for token in ("password", "passwd", "pwd", "secret", "token", "api_key", "apikey")
        ):
            return {
                "observations": [], "stdout": "", "stderr": "sensitive form field in GET blocked",
                "exit_code": 403, "runner": "builtin",
            }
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
        headers = self._normalize_mapping(request_cfg.get("headers"))
        body: Any = fields if method != "GET" else {}
        file_values = request_cfg.get("files", {})
        if file_values and (
            not isinstance(file_values, dict)
            or not file_values
            or any(
                name not in form.get("file_fields", [])
                or content != "SAGE_INVALID_SERIALIZED_OBJECT"
                for name, content in file_values.items()
            )
        ):
            return {
                "observations": [], "stdout": "", "stderr": "unsafe multipart payload blocked",
                "exit_code": 403, "runner": "builtin",
            }
        if method != "GET" and file_values:
            prepared = requests.Request(
                method,
                action,
                data=fields,
                files={
                    str(name): (
                        f"{name}.bin",
                        str(content).encode("utf-8"),
                        "application/octet-stream",
                    )
                    for name, content in file_values.items()
                },
            ).prepare()
            action = str(prepared.url)
            body = prepared.body
            headers = {**headers, "Content-Type": str(prepared.headers["Content-Type"])}
        payload = {
            "method": method,
            "url": action,
            "params": fields if method == "GET" else {},
            "data": body,
            "headers": headers,
            "allow_redirects": request_cfg.get("allow_redirects", True),
        }
        synthetic_step = {**step, "tool": "http_request", "params": payload}
        wargame = "ctf_wargame" in (step.get("signal_packs") or [])
        form_session = self._session(action)
        cookies_before = {
            cookie.name: cookie.value for cookie in (getattr(form_session, "cookies", None) or [])
        }
        session = form_session if wargame else None
        prior_cookies = dict(cookies_before) if session is not None else {}
        result = self.run(synthetic_step, {"runners": {"builtin": {"kind": "http_request"}}})
        if result.get("exit_code") == 0:
            auth_observations = self._login_success_observations(
                fields=fields,
                cookies_before=cookies_before,
                session=form_session,
                observations=result.get("observations") or [],
            )
            result["observations"].extend(auth_observations)
            note = self._keep_session_alive(
                action=action,
                fields=fields,
                session=form_session,
                logged_in=bool(auth_observations),
            )
            if note:
                result["stdout"] += f"\n{note}"
        if session is None or result.get("exit_code") != 0:
            return result
        cookies = [(cookie.name, cookie.value) for cookie in session.cookies]
        if not any(prior_cookies.get(name) != value and value.count(".") == 2 for name, value in cookies):
            return result
        landing_url = str(result.get("poc_evidence", {}).get("request_url", ""))
        if self._session_key(landing_url) != self._session_key(action):
            return result
        allowlist = self._scope_allowlist(step)
        with requests.Session() as control_session:
            control_session.verify = self.tls_verify

            def scoped_get(url: str, headers: dict[str, str]) -> requests.Response | None:
                response, _ = self._request_with_scope(
                    control_session,
                    method="GET",
                    url=url,
                    params={},
                    data=None,
                    json_body=None,
                    headers=headers,
                    timeout=min(int(step.get("timeout_sec", 60)), 30),
                    allow_redirects=False,
                    allowlist=allowlist,
                    apply_session_defaults=False,
                )
                return response

            try:
                observations, summary = replay_unsigned_jwt(
                    cookies=cookies, landing_url=landing_url, scoped_get=scoped_get
                )
            except (HTTPRequestBudgetExceeded, requests.RequestException) as exc:
                result["stderr"] = f"JWT replay stopped: {exc}"
                return result
        result["observations"].extend(observations)
        if summary:
            result["stdout"] += "\n" + summary
        return result

    def run(self, step: dict, tool: dict) -> dict:
        run_metrics = self._run_metrics.get()
        token = None
        operation_token = self._request_operation.set(str(step.get("tool", "") or "unattributed"))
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
            self._request_operation.reset(operation_token)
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
        probe = PROBE_REGISTRY.get(builtin_kind)
        if probe is not None:
            return probe(ProbeContext(self), step, request_cfg)
        if builtin_kind == "mcp_probe":
            return self._run_mcp_probe(step=step, request_cfg=request_cfg)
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

        persisted_response_url = (
            self._structure_only_url(str(response.url)) if template_id else str(response.url)
        )
        observations = self._extract_observations(
            target=target,
            request_cfg=request_cfg,
            response=response,
            packs=step.get("signal_packs"),
            response_url_override=persisted_response_url,
        )
        if (
            "ctf_wargame" in (step.get("signal_packs") or [])
            and method == "POST"
            and isinstance(data, str)
            and "xml" in str(headers.get("Content-Type", headers.get("content-type", ""))).lower()
            and any(item.get("value") == "flag_like_secret_disclosed" for item in observations)
            and any(token in urlparse(url).path.lower() for token in ("soap", "xml"))
        ):
            def send_xml_control(body: str) -> requests.Response | None:
                control, denial = self._request_with_scope(
                    session, method=method, url=url, params=params, data=body,
                    json_body=None, headers=headers, timeout=timeout,
                    allow_redirects=False, allowlist=allowlist,
                )
                return None if denial is not None else control

            try:
                xxe_finding = confirm_file_entity(data, response, send_xml_control)
            except (HTTPRequestBudgetExceeded, requests.RequestException):
                xxe_finding = None
            if xxe_finding is not None:
                observations.append(xxe_finding)
        title = next((item["value"][6:] for item in observations if item.get("type") == "service" and str(item.get("value", "")).startswith("title:")), "")
        stdout_lines = [
            f"URL: {persisted_response_url}",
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
                "request_url": persisted_response_url,
                "status": int(response.status_code),
                "response_length": len(self._response_text(response)),
                "response_sha256": hashlib.sha256(self._response_text(response).encode("utf-8", errors="replace")).hexdigest(),
                "response_headers": {
                    str(key): str(value)
                    for key, value in response.headers.items()
                    if not template_id
                    or str(key).lower() not in {
                        "authorization", "proxy-authorization", "set-cookie", "x-csrf-token",
                    }
                },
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
