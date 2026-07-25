"""Run SAGE against evaluation targets and collect the detection outputs to score.

``run_target`` drives the orchestrator in-process against a (usually local or authorized
wargame) target and returns its candidate queue + verification confirmations. ``score_target``
turns that into a ``RunScore``. Kept separate from :mod:`evalkit.scoring` so scoring stays
pure and unit-testable without any live requests.
"""

from __future__ import annotations

import contextlib
from collections import Counter
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import time
from typing import Any
from urllib.parse import urlparse

from sage.evalkit.scoring import RunScore, canonical_class, score_run


@contextlib.contextmanager
def _passive_only(enabled: bool):
    """Temporarily force SAGE into passive-only detection (no active probe channels)."""
    key = "SAGE_PASSIVE_ONLY"
    prior = os.environ.get(key)
    if enabled:
        os.environ[key] = "1"
    else:
        os.environ.pop(key, None)
    try:
        yield
    finally:
        if prior is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = prior


@dataclass
class TargetSpec:
    name: str
    target: str
    expected_classes: list[str] = field(default_factory=list)
    allowed_classes: list[str] = field(default_factory=list)
    expected_flag: bool = False
    profile: str = "normal"
    wargame: bool = False
    scope: list[str] = field(default_factory=list)
    instruction: str = ""
    scan_mode: str = "balanced"
    max_candidates: int | None = None
    max_requests: int | None = None
    max_rps: float | None = None
    max_wall_time_sec: float | None = None
    max_network_concurrency: int | None = None
    max_retries: int | None = None
    retry_backoff_sec: float | None = None
    stop_on_confirmed: bool | None = None
    identities: list[dict] = field(default_factory=list)
    benchmark_group: str = "custom"
    availability_url: str = ""
    session_setup: dict[str, Any] = field(default_factory=dict)
    tls_verify: bool = True

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TargetSpec":
        return cls(
            name=str(data.get("name") or data.get("target") or "target"),
            target=str(data["target"]),
            expected_classes=list(data.get("expected", []) or []),
            allowed_classes=list(data.get("allowed", []) or []),
            expected_flag=bool(data.get("flag", False)),
            profile=str(data.get("profile", "normal")),
            wargame=bool(data.get("wargame", False)),
            scope=list(data.get("scope", []) or []),
            instruction=str(data.get("instruction", "")),
            scan_mode=str(data.get("scan_mode", "balanced")),
            max_candidates=data.get("max_candidates"),
            max_requests=data.get("max_requests"),
            max_rps=data.get("max_rps"),
            max_wall_time_sec=data.get("max_wall_time_sec"),
            max_network_concurrency=data.get("max_network_concurrency"),
            max_retries=data.get("max_retries"),
            retry_backoff_sec=data.get("retry_backoff_sec"),
            stop_on_confirmed=data.get("stop_on_confirmed"),
            identities=list(data.get("identities", []) or []),
            benchmark_group=str(data.get("benchmark_group", "custom") or "custom"),
            availability_url=str(data.get("availability_url", "") or ""),
            session_setup=dict(data.get("session_setup", {}) or {}),
            tls_verify=bool(data.get("tls_verify", True)),
        )


@dataclass
class RunOutput:
    candidates: list[dict[str, Any]] = field(default_factory=list)
    confirmations: list[dict[str, Any]] = field(default_factory=list)
    verification: dict[str, Any] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)


def load_targets(path: str | Path) -> list[TargetSpec]:
    import yaml  # type: ignore

    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return [
        TargetSpec.from_dict(item)
        for item in data.get("targets", [])
        if item.get("target") and item.get("enabled", True) is not False
    ]


def _read_runlog(path_value: Any) -> list[dict[str, Any]]:
    if not path_value:
        return []
    try:
        data = json.loads(Path(str(path_value)).read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError):
        return []
    return [item for item in data if isinstance(item, dict)] if isinstance(data, list) else []


def _run_metrics(result: dict[str, Any], *, wall_time_sec: float) -> dict[str, Any]:
    """Collect metrics available without changing the production execution path.

    Probe implementations can issue multiple requests internally, so ``http_request_steps``
    deliberately counts orchestrator steps rather than pretending to be an exact wire-request
    count. A future exact ``request_count`` supplied by the orchestrator is preserved.
    """
    runlog = _read_runlog(result.get("runlog_path"))
    tool_counts = Counter(str(item.get("tool", "unknown")) for item in runlog)
    runner_counts = Counter(str(item.get("runner", "unknown")) for item in runlog)
    metrics = dict(result.get("metrics", {}) or {}) if isinstance(result.get("metrics", {}), dict) else {}
    if "request_count" not in metrics and isinstance(metrics.get("http_requests"), (int, float)):
        metrics["request_count"] = int(metrics["http_requests"])
    metrics.update(
        {
            "wall_time_sec": round(wall_time_sec, 6),
            "tool_runs": len(runlog),
            "cache_hits": sum(1 for item in runlog if item.get("cached") is True),
            "http_request_steps": tool_counts.get("http_request", 0),
            "tool_counts": dict(sorted(tool_counts.items())),
            "runner_counts": dict(sorted(runner_counts.items())),
        }
    )
    return metrics


def _configure_cache(orch: Any, *, cache_enabled: bool | None, cache_path: str | Path | None) -> None:
    runtime = getattr(orch, "runtime", None)
    if runtime is None:
        return
    if cache_enabled is not None:
        runtime.cache_enabled = cache_enabled
    if cache_path is None:
        return
    resolved = Path(cache_path).expanduser().resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    runtime._cache = None
    runtime._cache_path = lambda: resolved


def target_available(spec: TargetSpec, *, timeout: float = 1.5) -> tuple[bool, str]:
    """Cheap external-benchmark preflight. Built-in suites do not use this path."""
    import requests

    url = spec.availability_url or spec.target
    try:
        response = requests.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if response.status_code >= 500:
        return False, f"HTTP {response.status_code}"
    return True, f"HTTP {response.status_code}"


def _csrf_value(html: str, field_name: str) -> str:
    escaped = re.escape(field_name)
    patterns = (
        rf"name=[\"']{escaped}[\"'][^>]*value=[\"']([^\"']*)[\"']",
        rf"value=[\"']([^\"']*)[\"'][^>]*name=[\"']{escaped}[\"']",
    )
    for pattern in patterns:
        match = re.search(pattern, html or "", flags=re.IGNORECASE)
        if match:
            return match.group(1)
    return ""


def _prepare_benchmark_session(orch: Any, spec: TargetSpec) -> None:
    """Seed the orchestrator's HTTP session for an authorized local external benchmark.

    Supports static headers/cookies and a generic CSRF-aware form login. Credentials remain
    in memory and are never copied into SAGE steps, evidence, or metrics.
    """
    setup = spec.session_setup
    if not setup:
        return
    http_runner = getattr(getattr(orch, "runtime", None), "http", None)
    if http_runner is None:
        raise RuntimeError("benchmark session setup requires the HTTP runner")
    session = http_runner._session(spec.target)
    headers = setup.get("headers", {})
    cookies = setup.get("cookies", {})
    if isinstance(headers, dict):
        session.headers.update({str(key): str(value) for key, value in headers.items()})
    if isinstance(cookies, dict):
        session.cookies.update({str(key): str(value) for key, value in cookies.items()})

    def sync_browser_cookies() -> None:
        browser_runner = getattr(getattr(orch, "runtime", None), "browser", None)
        if browser_runner is None:
            return
        parsed = urlparse(spec.target)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        cookie_values = session.cookies.get_dict() if hasattr(session.cookies, "get_dict") else dict(session.cookies)
        browser_runner.session_cookies = [
            {"name": str(name), "value": str(value), "url": origin}
            for name, value in cookie_values.items()
        ]

    login = setup.get("login")
    if not isinstance(login, dict):
        sync_browser_cookies()
        return
    login_url = str(login.get("url", "") or "")
    if not login_url:
        raise RuntimeError("benchmark login requires url")
    timeout = float(login.get("timeout_sec", 5) or 5)
    source = session.get(login_url, timeout=timeout, allow_redirects=True)
    source.raise_for_status()
    fields = dict(login.get("fields", {}) or {})
    csrf_field = str(login.get("csrf_field", "") or "")
    if csrf_field:
        token = _csrf_value(source.text, csrf_field)
        if not token:
            raise RuntimeError(f"benchmark login CSRF field not found: {csrf_field}")
        fields[csrf_field] = token
    method = str(login.get("method", "POST") or "POST").upper()
    response = session.request(
        method,
        login_url,
        data=fields if method != "GET" else None,
        params=fields if method == "GET" else None,
        timeout=timeout,
        allow_redirects=True,
    )
    response.raise_for_status()
    success_contains = str(login.get("success_contains", "") or "")
    if success_contains and success_contains not in response.text:
        raise RuntimeError("benchmark login success marker not found")
    sync_browser_cookies()


def run_target(
    spec: TargetSpec,
    *,
    cache_enabled: bool | None = None,
    cache_path: str | Path | None = None,
) -> RunOutput:
    """Execute the orchestrator against ``spec`` and collect candidates + confirmations."""
    from sage.core.orchestrator import SAGECoreOrchestrator

    started = time.perf_counter()
    orch = SAGECoreOrchestrator(profile=spec.profile)
    _configure_cache(orch, cache_enabled=cache_enabled, cache_path=cache_path)
    if hasattr(orch.runtime, "configure_tls"):
        orch.runtime.configure_tls(spec.tls_verify)
    _prepare_benchmark_session(orch, spec)
    result = orch.run(
        target=spec.target,
        scenario="default",
        scope_allowlist=spec.scope,
        scan_mode=spec.scan_mode,
        instruction=spec.instruction,
        wargame_mode=spec.wargame,
        max_candidates=spec.max_candidates,
        max_requests=spec.max_requests,
        max_rps=spec.max_rps,
        max_wall_time_sec=spec.max_wall_time_sec,
        max_network_concurrency=spec.max_network_concurrency,
        max_retries=spec.max_retries,
        retry_backoff_sec=spec.retry_backoff_sec,
        stop_on_confirmed=spec.stop_on_confirmed,
        identities=spec.identities,
        tls_verify=spec.tls_verify,
    )
    candidates: list[dict[str, Any]] = []
    candidates_path = result.get("candidates_path")
    if candidates_path and Path(candidates_path).exists():
        try:
            candidates = json.loads(Path(candidates_path).read_text(encoding="utf-8")).get("candidates", [])
        except Exception:
            candidates = []
    verification = result.get("verification", {}) or {}
    confirmations = verification.get("confirmations", []) or []
    metrics = _run_metrics(result, wall_time_sec=time.perf_counter() - started)
    return RunOutput(
        candidates=candidates,
        confirmations=confirmations,
        verification=verification,
        metrics=metrics,
    )


def score_target(spec: TargetSpec, output: RunOutput) -> RunScore:
    score = score_run(
        target=spec.name,
        expected_classes=spec.expected_classes,
        candidates=output.candidates,
        confirmations=output.confirmations,
        expected_flag=spec.expected_flag,
        metrics=output.metrics,
    )
    allowed = {canonical_class(item) for item in spec.allowed_classes}
    if allowed:
        score.false_positives = [item for item in score.false_positives if item not in allowed]
    if spec.benchmark_group != "custom":
        score.metrics.setdefault("benchmark_group", spec.benchmark_group)
    return score


def run_scored(
    spec: TargetSpec,
    *,
    passive_only: bool = False,
    cache_enabled: bool | None = None,
    cache_path: str | Path | None = None,
) -> RunScore:
    """Run one target (optionally passive-only) and return its score. Unreachable/erroring
    targets yield an empty score rather than aborting a suite."""
    started = time.perf_counter()
    with _passive_only(passive_only):
        try:
            output = run_target(spec, cache_enabled=cache_enabled, cache_path=cache_path)
        except Exception as exc:
            output = RunOutput(
                metrics={
                    "wall_time_sec": round(time.perf_counter() - started, 6),
                    "error": str(exc)[:500],
                    "error_type": type(exc).__name__,
                }
            )
    return score_target(spec, output)
