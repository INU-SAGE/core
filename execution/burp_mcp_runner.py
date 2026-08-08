from __future__ import annotations

from dataclasses import dataclass, field
import json
import queue
import re
import socket
import threading
from typing import Any
from urllib.parse import urlencode, urljoin, urlparse, urlunparse

import requests

from sage.core.budget import HTTPRequestBudget, HTTPRequestBudgetExceeded
from sage.core.scope_guard import ScopeGuard


class BurpMCPError(RuntimeError):
    pass


def _jsonrpc_result(response: requests.Response) -> dict[str, Any]:
    content_type = str(response.headers.get("Content-Type", "")).lower()
    if "text/event-stream" in content_type:
        messages = []
        for line in response.text.splitlines():
            if line.startswith("data:"):
                try:
                    messages.append(json.loads(line[5:].strip()))
                except json.JSONDecodeError:
                    continue
        payload = next((item for item in reversed(messages) if isinstance(item, dict)), {})
    else:
        try:
            payload = response.json()
        except (requests.JSONDecodeError, ValueError) as exc:
            raise BurpMCPError("Burp MCP returned a non-JSON response") from exc
    if not isinstance(payload, dict):
        raise BurpMCPError("Burp MCP returned an invalid JSON-RPC response")
    if payload.get("error"):
        raise BurpMCPError(f"Burp MCP error: {payload['error']}")
    result = payload.get("result", {})
    return result if isinstance(result, dict) else {"value": result}


@dataclass
class BurpMCPClient:
    endpoint: str = "http://127.0.0.1:9876"
    session: requests.Session = field(default_factory=requests.Session)
    _request_id: int = field(default=0, init=False, repr=False)
    _call_lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _streamable_session_id: str = field(default="", init=False, repr=False)
    _transport: str = field(default="", init=False, repr=False)

    def _next_id(self) -> int:
        self._request_id += 1
        return self._request_id

    @staticmethod
    def _headers(session_id: str = "") -> dict[str, str]:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        return headers

    def _post(self, url: str, payload: dict[str, Any], timeout: int, session_id: str = "") -> requests.Response:
        response = self.session.post(
            url,
            json=payload,
            headers=self._headers(session_id),
            timeout=timeout,
            allow_redirects=False,
        )
        response.raise_for_status()
        return response

    def _initialize_payload(self, request_id: int) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "sage", "version": "0.1"},
            },
        }

    @staticmethod
    def _close_sse_response(response: requests.Response | None) -> None:
        if response is None:
            return
        sockets = []
        connection = getattr(getattr(response, "raw", None), "_connection", None)
        if connection is not None:
            sockets.append(getattr(connection, "sock", None))
        try:
            sockets.append(response.raw._fp.fp.raw._sock)
        except AttributeError:
            pass
        for stream_socket in sockets:
            if stream_socket is None:
                continue
            try:
                stream_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                stream_socket.close()
            except OSError:
                pass
        try:
            response.close()
        except (OSError, requests.RequestException):
            pass

    def _call_streamable(self, name: str, arguments: dict[str, Any], timeout: int) -> dict[str, Any]:
        session_id = self._streamable_session_id
        if not session_id:
            init_response = self._post(
                self.endpoint,
                self._initialize_payload(self._next_id()),
                timeout,
            )
            _jsonrpc_result(init_response)
            session_id = str(init_response.headers.get("Mcp-Session-Id", "") or "")
            self._post(
                self.endpoint,
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                timeout,
                session_id,
            )
            self._streamable_session_id = session_id
        response = self._post(
            self.endpoint,
            {
                "jsonrpc": "2.0",
                "id": self._next_id(),
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            timeout,
            session_id,
        )
        return _jsonrpc_result(response)

    def _call_sse(self, name: str, arguments: dict[str, Any], timeout: int) -> dict[str, Any]:
        endpoint_ready: queue.Queue[str | BaseException] = queue.Queue(maxsize=1)
        responses: queue.Queue[dict[str, Any] | BaseException] = queue.Queue()
        stop = threading.Event()
        holder: dict[str, requests.Response | None] = {"response": None}

        def read_stream() -> None:
            try:
                response = self.session.get(
                    self.endpoint,
                    headers={"Accept": "text/event-stream"},
                    stream=True,
                    timeout=(min(timeout, 5), timeout),
                    allow_redirects=False,
                )
                holder["response"] = response
                response.raise_for_status()
                current_event = ""
                announced = False
                for raw_line in response.iter_lines(decode_unicode=True):
                    if stop.is_set():
                        break
                    line = str(raw_line or "").strip()
                    if line.startswith("event:"):
                        current_event = line[6:].strip()
                        continue
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if current_event == "endpoint" and data and not announced:
                        endpoint_ready.put(urljoin(response.url, data))
                        announced = True
                        continue
                    if data.startswith("{"):
                        try:
                            parsed = json.loads(data)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                            responses.put(parsed)
                if not announced:
                    endpoint_ready.put(BurpMCPError("Burp MCP SSE endpoint event was not received"))
            except BaseException as exc:
                if endpoint_ready.empty():
                    endpoint_ready.put(exc)
                else:
                    responses.put(exc)

        thread = threading.Thread(target=read_stream, daemon=True)
        thread.start()
        try:
            endpoint_value = endpoint_ready.get(timeout=min(timeout, 10))
            if isinstance(endpoint_value, BaseException):
                raise endpoint_value
            post_url = str(endpoint_value)

            def rpc(payload: dict[str, Any], expect_result: bool = True) -> dict[str, Any]:
                post_response = self._post(post_url, payload, timeout)
                if not expect_result:
                    return {}
                if post_response.text.strip().startswith("{"):
                    return _jsonrpc_result(post_response)
                message = responses.get(timeout=timeout)
                if isinstance(message, BaseException):
                    raise message
                if message.get("error"):
                    raise BurpMCPError(f"Burp MCP error: {message['error']}")
                result = message.get("result", {})
                return result if isinstance(result, dict) else {"value": result}

            rpc(self._initialize_payload(self._next_id()))
            rpc(
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                expect_result=False,
            )
            return rpc(
                {
                    "jsonrpc": "2.0",
                    "id": self._next_id(),
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                }
            )
        finally:
            stop.set()
            self._close_sse_response(holder.get("response"))
            thread.join(timeout=1)

    def call_tool(self, name: str, arguments: dict[str, Any], timeout: int = 30) -> dict[str, Any]:
        with self._call_lock:
            if self._transport == "sse":
                return self._call_sse(name, arguments, timeout)
            if self._transport == "streamable":
                try:
                    return self._call_streamable(name, arguments, timeout)
                except (requests.RequestException, BurpMCPError, ValueError):
                    self._streamable_session_id = ""
                    self._transport = ""
            try:
                result = self._call_sse(name, arguments, timeout)
                self._transport = "sse"
                return result
            except (requests.RequestException, BurpMCPError, ValueError):
                result = self._call_streamable(name, arguments, timeout)
                self._transport = "streamable"
                return result


def _tool_text(result: dict[str, Any]) -> str:
    content = result.get("content", [])
    if isinstance(content, list):
        parts = [
            str(item.get("text", ""))
            for item in content
            if isinstance(item, dict) and item.get("type") == "text"
        ]
        if parts:
            return "\n".join(parts)
    value = result.get("value")
    if isinstance(value, str):
        return value
    return json.dumps(result, ensure_ascii=True)


def _response_parts(raw: str) -> tuple[int, dict[str, str], str]:
    matches = list(
        re.finditer(
            r"(?m)(?:^|httpResponse=)(HTTP/\d(?:\.\d)?\s+(\d{3})[^\r\n]*)",
            raw,
        )
    )
    if not matches:
        return 0, {}, raw
    match = matches[-1]
    response_text = raw[match.start(1) :]
    if raw.startswith("HttpRequestResponse{") and response_text.endswith("}"):
        response_text = response_text[:-1]
    head, separator, body = response_text.partition("\r\n\r\n")
    if not separator:
        head, separator, body = response_text.partition("\n\n")
    lines = head.replace("\r\n", "\n").splitlines()
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip()] = value.strip()
    return int(match.group(2)), headers, body


@dataclass
class BurpMCPRunner:
    enabled: bool = False
    approved: bool = False
    endpoint: str = "http://127.0.0.1:9876"
    request_budget: HTTPRequestBudget | None = None
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    analyzer: Any | None = None
    client: BurpMCPClient | None = None
    max_body_bytes: int = 65_536

    def configure(self, *, enabled: bool, approved: bool, endpoint: str) -> None:
        self.enabled = bool(enabled)
        self.approved = bool(approved)
        self.endpoint = str(endpoint or "http://127.0.0.1:9876").rstrip("/")
        self.client = None

    @staticmethod
    def _mapping(value: Any) -> dict[str, Any]:
        return dict(value) if isinstance(value, dict) else {}

    def _request(self, step: dict) -> tuple[str, str, dict[str, str], str]:
        params = self._mapping(step.get("params"))
        template_id = str(params.get("template_id", "") or "")
        if template_id and self.analyzer is not None and hasattr(self.analyzer, "_materialize_request_template"):
            try:
                materialized = self.analyzer._materialize_request_template(template_id)
            except KeyError as exc:
                raise ValueError("Burp replay references an unknown request template") from exc
            params = {
                **params,
                "method": materialized.get("method", params.get("method", "GET")),
                "url": materialized.get("url", params.get("url", "")),
                "params": materialized.get("params", params.get("params", {})),
                "data": materialized.get("data", params.get("data")),
                "json": materialized.get("json", params.get("json")),
                "headers": materialized.get("headers", params.get("headers", {})),
            }
        method = str(params.get("method", "GET") or "GET").upper()
        if method not in {"GET", "HEAD", "OPTIONS", "POST"}:
            raise ValueError(f"Burp replay blocked HTTP method: {method}")
        target = str(params.get("url", "") or step.get("target", ""))
        parsed = urlparse(target if "://" in target else f"http://{target}")
        query = self._mapping(params.get("params"))
        if query:
            existing = parsed.query
            rendered = urlencode(query, doseq=True)
            parsed = parsed._replace(query="&".join(item for item in (existing, rendered) if item))
        url = urlunparse(parsed)
        if any(
            token in (parsed.path or "").lower()
            for token in ("/logout", "/delete", "/remove", "/reset", "/password", "/checkout", "/purchase")
        ):
            raise ValueError("Burp replay blocked a potentially state-changing path")
        headers = {str(key): str(value) for key, value in self._mapping(params.get("headers")).items()}
        headers.setdefault("Host", parsed.netloc)
        headers.setdefault("User-Agent", "SAGE-Burp-MCP/0.1")
        body = ""
        if isinstance(params.get("json"), (dict, list)):
            body = json.dumps(params["json"], ensure_ascii=True, separators=(",", ":"))
            headers.setdefault("Content-Type", "application/json")
        elif isinstance(params.get("data"), dict):
            body = urlencode(params["data"], doseq=True)
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        elif params.get("data") is not None:
            body = str(params.get("data", ""))
        if len(body.encode("utf-8", errors="replace")) > self.max_body_bytes:
            raise ValueError("Burp replay body exceeds the safe size limit")
        if body:
            headers["Content-Length"] = str(len(body.encode("utf-8")))
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"
        request_lines = [f"{method} {path} HTTP/1.1"]
        request_lines.extend(f"{key}: {value}" for key, value in headers.items())
        raw_request = "\r\n".join(request_lines) + "\r\n\r\n" + body
        return url, method, headers, raw_request

    def run(self, step: dict, tool: dict) -> dict:
        if not self.enabled:
            return {"observations": [], "stdout": "", "stderr": "Burp MCP is not enabled", "exit_code": 127, "runner": "burp_mcp"}
        if not self.approved:
            return {"observations": [], "stdout": "", "stderr": "Burp MCP execution was not approved", "exit_code": 403, "runner": "burp_mcp"}
        mcp_host = str(urlparse(self.endpoint).hostname or "").lower()
        if mcp_host not in {"127.0.0.1", "localhost", "::1"}:
            return {
                "observations": [],
                "stdout": "",
                "stderr": "Burp MCP endpoint must be loopback-only",
                "exit_code": 403,
                "runner": "burp_mcp",
            }
        try:
            url, _, _, raw_request = self._request(step)
        except ValueError as exc:
            return {"observations": [], "stdout": "", "stderr": str(exc), "exit_code": 403, "runner": "burp_mcp"}
        allowlist = step.get("scope_allowlist", [])
        normalized_allowlist = list(allowlist) if isinstance(allowlist, list) else [str(allowlist)]
        # Burp owns the outbound socket, so perform the same resolved-IP and DNS-pinning
        # decision as builtin HTTP paths before handing it a hostname.
        decision = self.scope_guard.evaluate(url, normalized_allowlist)
        if not decision.allowed:
            return {
                "observations": [],
                "stdout": "",
                "stderr": f"Burp replay target out of scope: {decision.reason}",
                "exit_code": 77,
                "runner": "burp_mcp",
            }
        parsed = urlparse(url)
        timeout = max(1, min(int(step.get("timeout_sec", 30)), 60))
        lease = None
        try:
            if self.request_budget is not None:
                lease = self.request_budget.open_request(channel="burp_mcp_http")
            client = self.client or BurpMCPClient(self.endpoint)
            self.client = client
            result = client.call_tool(
                "send_http1_request",
                {
                    "content": raw_request,
                    "targetHostname": str(parsed.hostname or ""),
                    "targetPort": int(parsed.port or (443 if parsed.scheme == "https" else 80)),
                    "usesHttps": parsed.scheme == "https",
                },
                timeout=timeout,
            )
        except HTTPRequestBudgetExceeded as exc:
            return {
                "observations": [],
                "stdout": "",
                "stderr": str(exc),
                "exit_code": 75,
                "runner": "burp_mcp",
                "budget_exhausted": True,
            }
        except (requests.RequestException, BurpMCPError, ValueError, queue.Empty) as exc:
            return {"observations": [], "stdout": "", "stderr": str(exc), "exit_code": 1, "runner": "burp_mcp"}
        finally:
            if lease is not None:
                lease.close()

        raw_response = _tool_text(result)
        status, response_headers, body = _response_parts(raw_response)
        observations: list[dict[str, Any]] = [
            {"type": "integration", "value": "burp_mcp_replay", "confidence": 1.0},
            {"type": "endpoint", "value": url, "confidence": 0.9},
        ]
        if status:
            observations.append({"type": "http_status", "value": str(status), "confidence": 0.98})
        if self.analyzer is not None and status:
            response = requests.Response()
            response.status_code = status
            response.headers.update(response_headers)
            response.url = url
            response._content = body.encode("utf-8", errors="replace")
            response.encoding = "utf-8"
            try:
                observations.extend(
                    self.analyzer._extract_observations(
                        target=str(step.get("target", "")),
                        request_cfg=self._mapping(step.get("params")),
                        response=response,
                        packs=step.get("signal_packs"),
                    )
                )
            except Exception:
                pass
        deduped: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for item in observations:
            key = (str(item.get("type", "")), str(item.get("value", "")))
            if key not in seen:
                deduped.append(item)
                seen.add(key)
        return {
            "observations": deduped,
            "stdout": raw_response,
            "stderr": "",
            "exit_code": 0 if 100 <= status < 600 else 1,
            "runner": "burp_mcp",
            "http_requests": 1,
            "network_request_channels": {"burp_mcp_http": 1},
            "network_accounting": "exact",
            "poc_evidence": {
                "request_url": url,
                "status": status,
                "response_length": len(body),
                "transport": "burp_mcp",
            },
        }
