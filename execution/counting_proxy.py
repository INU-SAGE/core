"""Run-scoped forward proxy for metering subprocess HTTP traffic.

Plain HTTP requests are counted exactly before forwarding and consume the same shared
``HTTPRequestBudget`` as builtin and browser runners. HTTPS is carried through CONNECT;
without installing a trusted interception certificate the encrypted requests inside a
tunnel cannot be counted, so CONNECT operations are reported separately as approximate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess
import tempfile
import threading
from typing import Any
from urllib.parse import urlparse, urlunparse

from sage.core.budget import HTTPRequestBudget, HTTPRequestBudgetExceeded, HTTPRequestLease
from sage.core.scope_guard import ScopeDecision, ScopeGuard


_HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


class TLSInterceptionUnavailable(RuntimeError):
    pass


class TLSCertificateAuthority:
    """Ephemeral run-only CA used to count HTTP requests inside CONNECT tunnels."""

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="sage-proxy-ca-")
        self.root = Path(self._tmp.name)
        self.ca_key = self.root / "ca.key"
        self.ca_cert = self.root / "ca.pem"
        self._leaf_cache: dict[str, tuple[Path, Path]] = {}
        self._lock = threading.Lock()
        self._run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(self.ca_key),
                "-out",
                str(self.ca_cert),
                "-subj",
                "/CN=SAGE Ephemeral Network Meter",
                "-days",
                "1",
                "-sha256",
            ]
        )
        os.chmod(self.ca_key, 0o600)

    @staticmethod
    def _run(command: list[str]) -> None:
        try:
            proc = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
            raise TLSInterceptionUnavailable(f"openssl unavailable: {exc}") from exc
        if proc.returncode != 0:
            raise TLSInterceptionUnavailable((proc.stderr or "openssl failed").strip()[:500])

    def leaf(self, host: str) -> tuple[Path, Path]:
        normalized = host.strip().rstrip(".").lower()
        with self._lock:
            cached = self._leaf_cache.get(normalized)
            if cached is not None:
                return cached
            token = f"leaf-{len(self._leaf_cache) + 1}"
            key = self.root / f"{token}.key"
            csr = self.root / f"{token}.csr"
            cert = self.root / f"{token}.pem"
            ext = self.root / f"{token}.ext"
            try:
                ipaddress.ip_address(normalized)
                san = f"IP:{normalized}"
            except ValueError:
                san = f"DNS:{normalized}"
            ext.write_text(f"subjectAltName={san}\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
            self._run(
                [
                    "openssl",
                    "req",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    str(key),
                    "-out",
                    str(csr),
                    "-subj",
                    f"/CN={normalized}",
                ]
            )
            self._run(
                [
                    "openssl",
                    "x509",
                    "-req",
                    "-in",
                    str(csr),
                    "-CA",
                    str(self.ca_cert),
                    "-CAkey",
                    str(self.ca_key),
                    "-CAcreateserial",
                    "-out",
                    str(cert),
                    "-days",
                    "1",
                    "-sha256",
                    "-extfile",
                    str(ext),
                ]
            )
            os.chmod(key, 0o600)
            self._leaf_cache[normalized] = (cert, key)
            return cert, key

    def close(self) -> None:
        self._tmp.cleanup()


def proxied_loopback_target(
    target: str,
    *,
    include_https: bool = False,
) -> tuple[str, dict[str, str], dict[str, str]]:
    """Replace a loopback hostname with a non-loopback alias to prevent client bypass.

    Go's standard HTTP proxy logic deliberately bypasses localhost and loopback IPs even
    when ``NO_PROXY`` is empty. The alias makes proxy use mandatory; the forward proxy maps
    it back to the authorized original netloc and runner output is restored afterwards.
    HTTPS aliasing is enabled only when the proxy is intercepting TLS and can issue a leaf
    certificate for the alias.
    """
    parsed = urlparse(str(target or ""))
    hostname = (parsed.hostname or "").lower()
    is_loopback = hostname == "localhost" or hostname.startswith("127.") or hostname == "::1"
    allowed_schemes = {"http", "https"} if include_https else {"http"}
    if parsed.scheme not in allowed_schemes or not is_loopback or not parsed.netloc:
        return target, {}, {}
    alias_host = "sage-metered-target.invalid"
    alias_netloc = f"{alias_host}:{parsed.port}" if parsed.port else alias_host
    alias_url = urlunparse(parsed._replace(netloc=alias_netloc))
    real_origin = f"{parsed.scheme}://{parsed.netloc}"
    alias_origin = f"{parsed.scheme}://{alias_netloc}"
    return alias_url, {alias_netloc: parsed.netloc}, {alias_origin: real_origin}


@dataclass
class ProxyStats:
    http_requests: int = 0
    connect_tunnels: int = 0
    intercepted_tunnels: int = 0
    tls_interception_failures: int = 0
    response_bytes: int = 0
    denied_requests: int = 0
    budget_exhausted: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def record_http(self) -> None:
        with self._lock:
            self.http_requests += 1

    def record_connect(self) -> None:
        with self._lock:
            self.connect_tunnels += 1

    def record_intercepted_tunnel(self) -> None:
        with self._lock:
            self.intercepted_tunnels += 1

    def record_tls_interception_failure(self) -> None:
        with self._lock:
            self.tls_interception_failures += 1

    def record_response_bytes(self, size: int) -> None:
        with self._lock:
            self.response_bytes += max(0, int(size))

    def record_denial(self, *, budget_exhausted: bool = False) -> None:
        with self._lock:
            self.denied_requests += 1
            self.budget_exhausted = self.budget_exhausted or budget_exhausted

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "http_requests": self.http_requests,
                "connect_tunnels": self.connect_tunnels,
                "intercepted_tunnels": self.intercepted_tunnels,
                "tls_interception_failures": self.tls_interception_failures,
                "response_bytes": self.response_bytes,
                "denied_requests": self.denied_requests,
                "budget_exhausted": self.budget_exhausted,
            }


class _ProxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        budget: HTTPRequestBudget,
        channel: str,
        allowlist: list[str],
        timeout_sec: float,
        stats: ProxyStats,
        url_rewrites: dict[str, str],
        certificate_authority: TLSCertificateAuthority | None,
        upstream_verify: bool,
        scope_guard: ScopeGuard,
    ) -> None:
        super().__init__(server_address, _ProxyHandler)
        self.budget = budget
        self.channel = channel
        self.allowlist = allowlist
        self.timeout_sec = timeout_sec
        self.stats = stats
        self.scope_guard = scope_guard
        self.url_rewrites = dict(url_rewrites)
        self.certificate_authority = certificate_authority
        self.upstream_verify = upstream_verify

    def allowed(self, url: str) -> bool:
        return not self.allowlist or self.scope_guard.allow_resolved(
            target=url,
            allowlist=self.allowlist,
        )

    def authorize(self, url: str) -> ScopeDecision:
        if not self.allowlist:
            parsed = urlparse(url)
            host = parsed.hostname or ""
            try:
                records = self.scope_guard._resolve(host, parsed.port)
            except Exception:
                records = ()
            return ScopeDecision(bool(records), host, records, "dns_resolution_failed" if not records else "")
        return self.scope_guard.evaluate(url, self.allowlist)

    def rewrite_url(self, url: str) -> str:
        parsed = urlparse(url)
        real_netloc = self.url_rewrites.get(parsed.netloc)
        return urlunparse(parsed._replace(netloc=real_netloc)) if real_netloc else url

    def restore_location(self, value: str) -> str:
        for alias_netloc, real_netloc in self.url_rewrites.items():
            for scheme in ("http", "https"):
                real_origin = f"{scheme}://{real_netloc}"
                if value.startswith(real_origin):
                    return f"{scheme}://{alias_netloc}{value[len(real_origin):]}"
        return value


class _ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _tunnel_scheme = ""
    _tunnel_authority = ""

    @property
    def proxy_server(self) -> _ProxyServer:
        return self.server  # type: ignore[return-value]

    def log_message(self, *args: Any) -> None:
        return

    def _send_text(self, status: int, message: str) -> None:
        payload = message.encode("utf-8", errors="replace")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(payload)
            except (BrokenPipeError, ConnectionResetError):
                pass
        self.close_connection = True

    def _acquire(self) -> HTTPRequestLease | None:
        try:
            return self.proxy_server.budget.open_request(channel=self.proxy_server.channel)
        except HTTPRequestBudgetExceeded as exc:
            self.proxy_server.stats.record_denial(budget_exhausted=True)
            self._send_text(429, str(exc))
            return None

    def _request_url(self) -> str:
        if self.path.startswith(("http://", "https://")):
            return self.path
        if self._tunnel_scheme and self._tunnel_authority:
            return f"{self._tunnel_scheme}://{self._tunnel_authority}{self.path}"
        host = str(self.headers.get("Host", "") or "")
        return f"http://{host}{self.path}"

    def _open_upstream(
        self,
        url: str,
        decision: ScopeDecision,
    ) -> tuple[http.client.HTTPConnection, http.client.HTTPResponse]:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        addresses = list(decision.resolved_ips)
        if not addresses:
            addresses = [host]
        raw_socket: socket.socket | None = None
        last_error: OSError | None = None
        for address in addresses:
            try:
                raw_socket = socket.create_connection(
                    (address, port),
                    timeout=self.proxy_server.timeout_sec,
                )
                break
            except OSError as exc:
                last_error = exc
        if raw_socket is None:
            raise last_error or OSError("no authorized upstream address")
        if parsed.scheme == "https":
            context = (
                ssl.create_default_context()
                if self.proxy_server.upstream_verify
                else ssl._create_unverified_context()
            )
            raw_socket = context.wrap_socket(raw_socket, server_hostname=host)
        connection = http.client.HTTPConnection(host, port, timeout=self.proxy_server.timeout_sec)
        connection.sock = raw_socket
        path = urlunparse(("", "", parsed.path or "/", parsed.params, parsed.query, ""))
        try:
            content_length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            content_length = 0
        body = self.rfile.read(content_length) if content_length > 0 else None
        headers = {
            key: value
            for key, value in self.headers.items()
            if key.lower() not in _HOP_BY_HOP and key.lower() != "host"
        }
        headers["Host"] = parsed.netloc
        connection.request(self.command, path, body=body, headers=headers)
        return connection, connection.getresponse()

    def _forward(self) -> None:
        url = self.proxy_server.rewrite_url(self._request_url())
        decision = self.proxy_server.authorize(url)
        if not decision.allowed:
            self.proxy_server.stats.record_denial()
            self._send_text(
                403,
                f"external tool request out of scope: {url} ({decision.reason})",
            )
            return
        lease = self._acquire()
        if lease is None:
            return
        self.proxy_server.stats.record_http()

        try:
            connection, response = self._open_upstream(url, decision)
        except (OSError, ssl.SSLError, http.client.HTTPException) as exc:
            lease.close()
            self._send_text(502, f"proxy upstream error: {exc}")
            return

        try:
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() not in _HOP_BY_HOP:
                    if key.lower() == "location":
                        value = self.proxy_server.restore_location(value)
                    self.send_header(key, value)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                while True:
                    chunk = response.read(65_536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.proxy_server.stats.record_response_bytes(len(chunk))
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            response.close()
            connection.close()
            lease.close()
            self.close_connection = True

    def do_CONNECT(self) -> None:  # noqa: N802
        host, separator, raw_port = self.path.rpartition(":")
        try:
            port = int(raw_port) if separator else 443
        except ValueError:
            self._send_text(400, "invalid CONNECT target")
            return
        host = host if separator else self.path
        client_host = host
        client_port = port
        scope_url = self.proxy_server.rewrite_url(f"https://{host}:{port}/")
        parsed_scope = urlparse(scope_url)
        host = parsed_scope.hostname or host
        port = parsed_scope.port or port
        decision = self.proxy_server.authorize(scope_url)
        if not decision.allowed:
            self.proxy_server.stats.record_denial()
            self._send_text(
                403,
                f"external tool CONNECT out of scope: {scope_url} ({decision.reason})",
            )
            return
        if self.proxy_server.certificate_authority is not None:
            self._intercept_connect(
                certificate_host=client_host,
                tunnel_authority=f"{client_host}:{client_port}",
            )
            return
        lease = self._acquire()
        if lease is None:
            return
        self.proxy_server.stats.record_connect()
        addresses = list(decision.resolved_ips) or [host]
        try:
            upstream = socket.create_connection(
                (addresses[0], port),
                timeout=self.proxy_server.timeout_sec,
            )
        except OSError as exc:
            lease.close()
            self._send_text(502, f"CONNECT upstream error: {exc}")
            return

        self.send_response(200, "Connection Established")
        self.send_header("Connection", "close")
        self.end_headers()
        sockets = [self.connection, upstream]
        try:
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, self.proxy_server.timeout_sec)
                if exceptional or not readable:
                    break
                for source in readable:
                    data = source.recv(65_536)
                    if not data:
                        return
                    destination = upstream if source is self.connection else self.connection
                    destination.sendall(data)
        except (OSError, ValueError):
            pass
        finally:
            upstream.close()
            lease.close()
            self.close_connection = True

    def _intercept_connect(self, *, certificate_host: str, tunnel_authority: str) -> None:
        authority = self.proxy_server.certificate_authority
        assert authority is not None
        try:
            cert, key = authority.leaf(certificate_host)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=str(cert), keyfile=str(key))
            self.send_response(200, "Connection Established")
            self.end_headers()
            tls_socket = context.wrap_socket(self.connection, server_side=True)
            self.connection = tls_socket
            self.rfile = tls_socket.makefile("rb", self.rbufsize)
            self.wfile = tls_socket.makefile("wb", self.wbufsize)
            self._tunnel_scheme = "https"
            self._tunnel_authority = tunnel_authority
            self.close_connection = False
            self.proxy_server.stats.record_intercepted_tunnel()
            self.handle_one_request()
        except (OSError, ssl.SSLError, TLSInterceptionUnavailable):
            self.proxy_server.stats.record_tls_interception_failure()
        finally:
            self.close_connection = True

    do_GET = _forward
    do_HEAD = _forward
    do_POST = _forward
    do_PUT = _forward
    do_PATCH = _forward
    do_DELETE = _forward
    do_OPTIONS = _forward


@dataclass
class CountingHTTPProxy:
    budget: HTTPRequestBudget
    channel: str = "external_tool_http"
    allowlist: list[str] = field(default_factory=list)
    timeout_sec: float = 30.0
    bind_host: str = "127.0.0.1"
    url_rewrites: dict[str, str] = field(default_factory=dict)
    enable_tls_intercept: bool = False
    upstream_verify: bool = True
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    stats: ProxyStats = field(default_factory=ProxyStats, init=False)
    _server: _ProxyServer | None = field(default=None, init=False, repr=False)
    _thread: threading.Thread | None = field(default=None, init=False, repr=False)
    _certificate_authority: TLSCertificateAuthority | None = field(default=None, init=False, repr=False)

    @property
    def url(self) -> str:
        if self._server is None:
            return ""
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "CountingHTTPProxy":
        if self._server is not None:
            return self
        if self.enable_tls_intercept:
            self._certificate_authority = TLSCertificateAuthority()
        self._server = _ProxyServer(
            (self.bind_host, 0),
            budget=self.budget,
            channel=self.channel,
            allowlist=list(self.allowlist),
            timeout_sec=max(0.1, float(self.timeout_sec)),
            stats=self.stats,
            url_rewrites=self.url_rewrites,
            certificate_authority=self._certificate_authority,
            upstream_verify=self.upstream_verify,
            scope_guard=self.scope_guard,
        )
        self._thread = threading.Thread(
            target=lambda: self._server and self._server.serve_forever(poll_interval=0.05),
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2)
        self._server = None
        self._thread = None
        if self._certificate_authority is not None:
            self._certificate_authority.close()
            self._certificate_authority = None

    def __enter__(self) -> "CountingHTTPProxy":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        self.stop()
        return False

    def environment(self, *, url: str | None = None) -> dict[str, str]:
        proxy_url = url or self.url
        environment = {
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "ALL_PROXY": proxy_url,
            "http_proxy": proxy_url,
            "https_proxy": proxy_url,
            "all_proxy": proxy_url,
            "NO_PROXY": "",
            "no_proxy": "",
        }
        if self._certificate_authority is not None:
            ca_path = str(self._certificate_authority.ca_cert)
            environment.update(
                {
                    "SSL_CERT_FILE": ca_path,
                    "REQUESTS_CA_BUNDLE": ca_path,
                    "CURL_CA_BUNDLE": ca_path,
                    "NODE_EXTRA_CA_CERTS": ca_path,
                }
            )
        return environment

    @property
    def ca_cert_path(self) -> str:
        if self._certificate_authority is None:
            return ""
        return str(self._certificate_authority.ca_cert)

    def result_metrics(self) -> dict[str, Any]:
        snapshot = self.stats.snapshot()
        total = int(snapshot["http_requests"]) + int(snapshot["connect_tunnels"])
        accounting = "exact" if not snapshot["connect_tunnels"] else "connect_only"
        return {
            "http_requests": total,
            "http_response_bytes": int(snapshot["response_bytes"]),
            "network_request_channels": {self.channel: total} if total else {},
            "network_accounting": accounting,
            "network_connect_tunnels": int(snapshot["connect_tunnels"]),
            "network_tls_intercepted_tunnels": int(snapshot["intercepted_tunnels"]),
            "network_tls_interception_failures": int(snapshot["tls_interception_failures"]),
            "network_denied_requests": int(snapshot["denied_requests"]),
            "budget_exhausted": bool(snapshot["budget_exhausted"]),
        }
