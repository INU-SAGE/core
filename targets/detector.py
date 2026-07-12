from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from urllib import error, request
from urllib.parse import urlparse


@dataclass(frozen=True)
class TargetSpec:
    original: str
    kind: str
    normalized: str


@dataclass(frozen=True)
class MCPDetectionResult:
    is_mcp: bool
    transport: str
    reason: str


def _looks_like_local_path(raw: str) -> bool:
    if not raw or "://" in raw:
        return False
    return raw.startswith(("/", "./", "../", "~")) or ("\\" in raw)


def detect_target_spec(target: str) -> TargetSpec:
    raw = (target or "").strip()
    # Fast path: an explicit http(s) URL can never be an existing local file/repo, so skip
    # the filesystem stat entirely. This is the common case in web scans, where
    # detect_target_spec runs on every planner step.
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        if parsed.scheme in {"http", "https"} and (parsed.netloc or parsed.path):
            if not parsed.netloc and parsed.path.startswith("/"):
                return TargetSpec(original=raw, kind="unknown", normalized=raw)
            return TargetSpec(original=raw, kind="web", normalized=raw)
        return TargetSpec(original=raw, kind="unknown", normalized=raw)
    path = Path(raw).expanduser()
    if raw and path.exists():
        resolved = str(path.resolve())
        if path.is_dir():
            return TargetSpec(original=raw, kind="repo", normalized=resolved)
        return TargetSpec(original=raw, kind="file", normalized=resolved)
    if _looks_like_local_path(raw):
        return TargetSpec(original=raw, kind="unknown", normalized=raw)

    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    if parsed.scheme in {"http", "https"} and (parsed.netloc or parsed.path):
        if "://" in raw and not parsed.netloc and parsed.path.startswith("/"):
            return TargetSpec(original=raw, kind="unknown", normalized=raw)
        if "://" in raw:
            return TargetSpec(original=raw, kind="web", normalized=raw)
        return TargetSpec(original=raw, kind="web", normalized=f"http://{raw}")

    return TargetSpec(original=raw, kind="unknown", normalized=raw)


def detect_mcp_endpoint(target: str, timeout_sec: int = 2) -> MCPDetectionResult:
    spec = detect_target_spec(target)
    if spec.kind != "web":
        return MCPDetectionResult(is_mcp=False, transport="", reason="not_web_target")

    parsed = urlparse(spec.normalized)
    if parsed.scheme not in {"http", "https"}:
        return MCPDetectionResult(is_mcp=False, transport="", reason="unsupported_scheme")

    headers = {"Accept": "text/event-stream, application/json"}
    try:
        req = request.Request(spec.normalized, headers=headers, method="GET")
        with request.urlopen(req, timeout=timeout_sec) as resp:
            content_type = str(resp.headers.get("Content-Type", "")).lower()
            body = resp.read(4096).decode("utf-8", errors="replace")
        lowered = body.lower()
        if "text/event-stream" in content_type and ("event: endpoint" in lowered or "event: message" in lowered):
            return MCPDetectionResult(is_mcp=True, transport="sse", reason="sse_endpoint_detected")
        if "\"jsonrpc\"" in lowered and ("protocolversion" in lowered or "serverinfo" in lowered or "\"tools\"" in lowered):
            return MCPDetectionResult(is_mcp=True, transport="http_jsonrpc", reason="jsonrpc_response_detected")
    except Exception:
        pass

    initialize_payload = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "sage-detector", "version": "0.1"},
            },
        },
        ensure_ascii=True,
    ).encode("utf-8")
    try:
        req = request.Request(
            spec.normalized,
            data=initialize_payload,
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            method="POST",
        )
        with request.urlopen(req, timeout=timeout_sec) as resp:
            content_type = str(resp.headers.get("Content-Type", "")).lower()
            body = resp.read(4096).decode("utf-8", errors="replace")
        lowered = body.lower()
        if "\"jsonrpc\"" in lowered and ("protocolversion" in lowered or "serverinfo" in lowered or "\"capabilities\"" in lowered):
            return MCPDetectionResult(is_mcp=True, transport="http_jsonrpc", reason="initialize_response_detected")
        if "text/event-stream" in content_type and ("event: endpoint" in lowered or "accepted" in lowered):
            return MCPDetectionResult(is_mcp=True, transport="sse", reason="initialize_sse_detected")
    except error.HTTPError as exc:
        try:
            detail = exc.read().decode("utf-8", errors="replace").lower()
        except Exception:
            detail = ""
        if "\"jsonrpc\"" in detail and ("protocolversion" in detail or "serverinfo" in detail):
            return MCPDetectionResult(is_mcp=True, transport="http_jsonrpc", reason="initialize_error_body_detected")
    except Exception:
        pass

    return MCPDetectionResult(is_mcp=False, transport="", reason="no_mcp_signal")
