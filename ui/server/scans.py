"""Supervision of operator-started scans.

A scan runs as a child process invoked with an explicit argv list — never a shell
string — and every field that reaches that list is validated here. The browser
chooses from a fixed set of options; it never supplies raw command text.

Scope is mandatory. ``ScopeGuard`` treats an empty allowlist as "no restriction",
so a dashboard that let a scan start without one could point the engine at a host
the operator never authorised.
"""

from __future__ import annotations

import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

PROFILES = ("safe", "normal", "exploit")
SCAN_MODES = ("quick", "balanced", "deep")

# Enough to review a run in the browser without letting an unbounded process fill memory.
_MAX_LOG_LINES = 5_000
_SCOPE_RULE = re.compile(r"^[A-Za-z0-9_.:\-*\[\]/]{1,253}$")


class ScanRequestError(ValueError):
    """The submitted scan options are not acceptable."""


@dataclass
class ScanOptions:
    target: str
    scope: list[str]
    profile: str = "safe"
    scan_mode: str = "balanced"
    instruction: str = ""
    offline: bool = False
    max_requests: int | None = None
    max_rps: float | None = None
    max_wall_time: float | None = None
    max_candidates: int | None = None
    llm_budget_usd: float | None = None
    program_rules: str = ""
    passive_only: bool = False
    triage_with_llm: bool = False
    auto_auth: bool = False
    auto_idor: bool = False
    wargame: bool = False
    poc: bool = False
    burp: bool = False
    interactive_login: bool = False
    login_url: str = ""
    login_complete_url: str = ""
    login_browser: str = "chromium"
    login_timeout: int = 300
    auth_scope: list[str] = field(default_factory=list)

    @classmethod
    def parse(cls, payload: dict[str, Any]) -> "ScanOptions":
        target = str(payload.get("target", "") or "").strip()
        if not target:
            raise ScanRequestError("target is required")
        if len(target) > 2048:
            raise ScanRequestError("target is too long")
        parsed = urlparse(target if "://" in target else f"http://{target}")
        if parsed.scheme not in {"http", "https"}:
            raise ScanRequestError("target must be an http or https URL")
        if not parsed.hostname:
            raise ScanRequestError("target has no hostname")

        profile = str(payload.get("profile", "safe") or "safe").strip()
        if profile not in PROFILES:
            raise ScanRequestError(f"profile must be one of {', '.join(PROFILES)}")

        scan_mode = str(payload.get("scan_mode", "balanced") or "balanced").strip()
        if scan_mode not in SCAN_MODES:
            raise ScanRequestError(f"scan_mode must be one of {', '.join(SCAN_MODES)}")

        raw_scope = payload.get("scope") or []
        if isinstance(raw_scope, str):
            raw_scope = [raw_scope]
        if not isinstance(raw_scope, list):
            raise ScanRequestError("scope must be a list of allowlist rules")
        scope = [str(item).strip() for item in raw_scope if str(item).strip()]
        if not scope:
            # An empty allowlist disables scope checking rather than denying, so the
            # dashboard refuses to start a scan that has no authorised boundary.
            raise ScanRequestError("at least one scope rule is required")
        if len(scope) > 64:
            raise ScanRequestError("too many scope rules")
        for rule in scope:
            if not _SCOPE_RULE.match(rule):
                raise ScanRequestError(f"invalid scope rule: {rule}")

        instruction = str(payload.get("instruction", "") or "").strip()
        if len(instruction) > 2000:
            raise ScanRequestError("instruction is too long")
        program_rules = str(payload.get("program_rules", "") or "").strip()
        if len(program_rules) > 10_000:
            raise ScanRequestError("program_rules is too long")
        passive_only = _flag(payload, "passive_only")
        triage_with_llm = _flag(payload, "triage_with_llm")
        offline = _flag(payload, "offline")
        wargame = _flag(payload, "wargame")
        poc = _flag(payload, "poc")
        burp = _flag(payload, "burp")
        if triage_with_llm and not passive_only:
            raise ScanRequestError("triage_with_llm requires passive_only")
        if triage_with_llm and offline:
            raise ScanRequestError("triage_with_llm cannot run offline")
        if passive_only and (wargame or poc or burp):
            raise ScanRequestError("passive_only cannot use wargame, poc, or burp")
        interactive_login = _flag(payload, "interactive_login")
        login_url = str(payload.get("login_url", "") or "").strip()
        complete_url = str(payload.get("login_complete_url", "") or "").strip()
        login_browser = str(payload.get("login_browser", "chromium") or "chromium").strip()
        auth_scope = payload.get("auth_scope") or []
        if not isinstance(auth_scope, list) or len(auth_scope) > 16:
            raise ScanRequestError("auth_scope must be a list of at most 16 host rules")
        auth_scope = [str(item).strip() for item in auth_scope if str(item).strip()]
        if any(not _SCOPE_RULE.fullmatch(rule) for rule in auth_scope):
            raise ScanRequestError("invalid auth_scope rule")
        if login_browser not in {"chromium", "chrome", "msedge"}:
            raise ScanRequestError("login_browser must be chromium, chrome, or msedge")
        if len(login_url) > 2048 or len(complete_url) > 2048:
            raise ScanRequestError("login URL is too long")
        if interactive_login:
            if not complete_url:
                raise ScanRequestError("login_complete_url is required for dashboard login")
            if login_url:
                parsed_login = urlparse(login_url)
                if parsed_login.scheme not in {"http", "https"} or not parsed_login.hostname:
                    raise ScanRequestError("login_url must be an http or https URL")
        elif login_url or complete_url or auth_scope:
            raise ScanRequestError("login options require interactive_login")

        return cls(
            target=target,
            scope=scope,
            profile=profile,
            scan_mode=scan_mode,
            instruction=instruction,
            offline=offline or (passive_only and not triage_with_llm),
            max_requests=_optional_int(payload.get("max_requests"), "max_requests", 1, 1_000_000),
            max_rps=_optional_float(payload.get("max_rps"), "max_rps", 0.01, 1000.0),
            max_wall_time=_optional_float(payload.get("max_wall_time"), "max_wall_time", 1.0, 86_400.0),
            max_candidates=_optional_int(payload.get("max_candidates"), "max_candidates", 1, 1000),
            llm_budget_usd=_optional_float(payload.get("llm_budget_usd"), "llm_budget_usd", 0.01, 10_000.0),
            program_rules=program_rules,
            passive_only=passive_only,
            triage_with_llm=triage_with_llm,
            auto_auth=_flag(payload, "auto_auth"),
            auto_idor=_flag(payload, "auto_idor"),
            wargame=wargame,
            poc=poc,
            burp=burp,
            interactive_login=interactive_login,
            login_url=login_url,
            login_complete_url=complete_url,
            login_browser=login_browser,
            login_timeout=_optional_int(payload.get("login_timeout", 300), "login_timeout", 1, 3600) or 300,
            auth_scope=auth_scope,
        )

    def argv(self) -> list[str]:
        argv = [
            sys.executable,
            "-m",
            "sage.app.cli",
            "run",
            self.target,
            "--profile",
            self.profile,
            "--scan-mode",
            self.scan_mode,
        ]
        for rule in self.scope:
            argv += ["--scope", rule]
        if self.instruction:
            argv += ["--instruction", self.instruction]
        if self.offline:
            argv.append("--offline")
        if self.max_requests is not None:
            argv += ["--max-requests", str(self.max_requests)]
        if self.max_rps is not None:
            argv += ["--max-rps", str(self.max_rps)]
        if self.max_wall_time is not None:
            argv += ["--max-wall-time", str(self.max_wall_time)]
        if self.max_candidates is not None:
            argv += ["--max-candidates", str(self.max_candidates)]
        if self.llm_budget_usd is not None:
            argv += ["--llm-budget-usd", str(self.llm_budget_usd)]
        if self.program_rules:
            argv += ["--program-rules", self.program_rules]
        if self.passive_only:
            argv.append("--passive-only")
        if self.triage_with_llm:
            argv.append("--triage-with-llm")
        if self.auto_auth:
            argv.append("--auto-auth")
        if self.auto_idor:
            argv.append("--auto-idor")
        if self.wargame:
            argv.append("--wargame")
        if self.poc:
            argv.append("--poc")
        if self.burp:
            argv += ["--burp", "--approve-burp"]
        if self.interactive_login:
            argv += ["--interactive-login", "--login-complete-url", self.login_complete_url]
            argv += ["--login-browser", self.login_browser, "--login-timeout", str(self.login_timeout)]
            if self.login_url:
                argv += ["--login-url", self.login_url]
            for rule in self.auth_scope:
                argv += ["--auth-scope", rule]
        return argv


def _flag(payload: dict[str, Any], name: str) -> bool:
    value = payload.get(name, False)
    if not isinstance(value, bool):
        raise ScanRequestError(f"{name} must be a boolean")
    return value


def _optional_int(value: Any, name: str, low: int, high: int) -> int | None:
    if value in (None, ""):
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ScanRequestError(f"{name} must be an integer") from exc
    if not low <= parsed <= high:
        raise ScanRequestError(f"{name} must be between {low} and {high}")
    return parsed


def _optional_float(value: Any, name: str, low: float, high: float) -> float | None:
    if value in (None, ""):
        return None
    try:
        parsed = float(value)
    except (TypeError, ValueError) as exc:
        raise ScanRequestError(f"{name} must be a number") from exc
    if not low <= parsed <= high:
        raise ScanRequestError(f"{name} must be between {low} and {high}")
    return parsed


def safe_target_dir(target: str) -> str:
    """Mirror the orchestrator's artifact directory naming for a target."""
    return target.replace("://", "_").replace("/", "_").replace(":", "_")


@dataclass
class Scan:
    scan_id: str
    options: ScanOptions
    status: str = "starting"
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    exit_code: int | None = None
    error: str = ""
    artifact_target: str = ""
    _log: deque[str] = field(default_factory=lambda: deque(maxlen=_MAX_LOG_LINES), repr=False)
    _process: subprocess.Popen | None = field(default=None, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _line_count: int = 0

    def append(self, line: str) -> None:
        with self._lock:
            self._log.append(line)
            self._line_count += 1

    def log_lines(self, offset: int = 0) -> tuple[list[str], int]:
        """Return lines after ``offset`` plus the new absolute offset.

        The buffer is bounded, so a caller that fell far behind resumes at the oldest
        retained line instead of silently receiving an incomplete tail.
        """
        with self._lock:
            total = self._line_count
            buffered = list(self._log)
        oldest = total - len(buffered)
        start = max(0, offset - oldest)
        return buffered[start:], total

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            line_count = self._line_count
        display_argv = self.options.argv()
        for flag in ("--instruction", "--program-rules"):
            if flag in display_argv:
                display_argv[display_argv.index(flag) + 1] = "[redacted]"
        return {
            "scan_id": self.scan_id,
            "status": self.status,
            "target": self.options.target,
            "profile": self.options.profile,
            "scan_mode": self.options.scan_mode,
            "scope": list(self.options.scope),
            "offline": self.options.offline,
            "passive_only": self.options.passive_only,
            "auto_auth": self.options.auto_auth,
            "auto_idor": self.options.auto_idor,
            "wargame": self.options.wargame,
            "poc": self.options.poc,
            "burp": self.options.burp,
            "interactive_login": self.options.interactive_login,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "exit_code": self.exit_code,
            "error": self.error,
            "artifact_target": self.artifact_target,
            "log_lines": line_count,
            "command": " ".join(shlex.quote(part) for part in display_argv),
        }


class ScanSupervisor:
    """Starts, streams, and stops scan subprocesses."""

    def __init__(self, project_root: Path, *, max_concurrent: int = 2) -> None:
        self.project_root = Path(project_root).resolve()
        self.max_concurrent = max_concurrent
        self._scans: dict[str, Scan] = {}
        self._lock = threading.Lock()

    def list_scans(self) -> list[dict[str, Any]]:
        with self._lock:
            scans = list(self._scans.values())
        scans.sort(key=lambda item: item.started_at, reverse=True)
        return [scan.to_dict() for scan in scans]

    def get(self, scan_id: str) -> Scan:
        with self._lock:
            scan = self._scans.get(scan_id)
        if scan is None:
            raise LookupError(f"unknown scan: {scan_id}")
        return scan

    def _running_count(self) -> int:
        return sum(1 for scan in self._scans.values() if scan.status in {"starting", "running"})

    def start(self, options: ScanOptions) -> Scan:
        with self._lock:
            if self._running_count() >= self.max_concurrent:
                raise ScanRequestError(
                    f"too many concurrent scans (limit {self.max_concurrent}); stop one first"
                )
            scan = Scan(
                scan_id=uuid.uuid4().hex[:12],
                options=options,
                artifact_target=safe_target_dir(options.target),
            )
            self._scans[scan.scan_id] = scan

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        try:
            process = subprocess.Popen(
                options.argv(),
                cwd=str(self.project_root),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                text=True,
                bufsize=1,
                # Own process group, so stopping a scan also stops the tools it spawned.
                start_new_session=True,
            )
        except OSError as exc:
            scan.status = "failed"
            scan.error = f"could not start scan: {exc}"
            scan.finished_at = time.time()
            return scan

        scan._process = process
        scan.status = "running"
        threading.Thread(target=self._pump, args=(scan,), daemon=True).start()
        return scan

    def _pump(self, scan: Scan) -> None:
        process = scan._process
        assert process is not None
        try:
            if process.stdout is not None:
                for line in process.stdout:
                    scan.append(line.rstrip("\n"))
        except (OSError, ValueError) as exc:
            scan.append(f"[dashboard] log stream ended: {exc}")
        finally:
            exit_code = process.wait()
            scan.exit_code = exit_code
            scan.finished_at = time.time()
            if scan.status == "stopping":
                scan.status = "stopped"
            elif exit_code == 0:
                scan.status = "completed"
            else:
                scan.status = "failed"
                if not scan.error:
                    scan.error = f"scan exited with code {exit_code}"

    def stop(self, scan_id: str) -> Scan:
        scan = self.get(scan_id)
        process = scan._process
        if process is None or process.poll() is not None:
            return scan
        scan.status = "stopping"
        try:
            os.killpg(os.getpgid(process.pid), signal.SIGTERM)
        except (OSError, ProcessLookupError):
            process.terminate()
        return scan

    def stream(self, scan_id: str, *, poll_interval: float = 0.4) -> Iterator[str]:
        """Yield server-sent events for one scan until it finishes."""
        scan = self.get(scan_id)
        offset = 0
        while True:
            lines, offset = scan.log_lines(offset)
            for line in lines:
                yield _sse("log", line)
            yield _sse("status", scan.status)
            if scan.status in {"completed", "failed", "stopped"}:
                remaining, offset = scan.log_lines(offset)
                for line in remaining:
                    yield _sse("log", line)
                yield _sse("done", scan.status)
                return
            time.sleep(poll_interval)


def _sse(event: str, data: str) -> str:
    payload = "\n".join(f"data: {chunk}" for chunk in str(data).split("\n"))
    return f"event: {event}\n{payload}\n\n"
