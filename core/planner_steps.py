"""Step-builder helpers for the adaptive planner.

These turn a tool + target (or an LLM-proposed request payload) into the concrete step
dict shape the execution runtime consumes. They also render ``{target}``/``{web_target}``/
``{artifact_root}`` placeholders inside command and request structures. Pure functions
with no planner state, extracted from ``AdaptivePlannerSelfCorrection`` so the planner
core keeps only orchestration/decision logic.
"""

from __future__ import annotations

import json
from pathlib import Path
import shlex
import textwrap
from typing import Any
from urllib.parse import urljoin, urlparse

from sage.codeintel.indexer import SCAN_FILE_NAMES, SCAN_SUFFIXES, SKIP_DIRS
from sage.core import planner_commands
from sage.targets import detect_target_spec


_ROUTE_SCOPED_PROBES = frozenset(
    {
        "differential_probe",
        "oob_probe",
        "misconfig_probe",
        "ssti_probe",
        "nosqli_probe",
        "authz_probe",
    }
)


def step_signature(step_item: dict[str, Any]) -> str:
    """Return the canonical identity used to deduplicate planned work."""
    tool_name = str(step_item.get("tool", ""))
    target_name = str(step_item.get("target", ""))
    params_value = step_item.get("params", {})
    if tool_name == "http_request" and isinstance(params_value, dict):
        method = str(params_value.get("method", "GET")).upper()
        url = str(params_value.get("url", "") or "").strip()
        path = str(params_value.get("path", "") or "").strip()
        if not url and path:
            url = path if path.startswith(("http://", "https://")) else urljoin(
                target_name.rstrip("/") + "/", path.lstrip("/")
            )
        if url:
            parsed = urlparse(url)
            canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            signature_payload = {
                "method": method,
                "url": canonical_url,
                "headers": params_value.get("headers", {}),
                "params": params_value.get("params", {}),
                "data": params_value.get("data", {}),
                "json": params_value.get("json", {}),
            }
            try:
                params_text = json.dumps(signature_payload, sort_keys=True, ensure_ascii=True)
            except TypeError:
                params_text = str(signature_payload)
            return f"{tool_name}|{params_text}"
    if tool_name == "browser_visit" and isinstance(params_value, dict):
        url = str(params_value.get("url", "") or "").strip()
        path = str(params_value.get("path", "") or "").strip()
        if not url and path:
            url = urljoin(target_name.rstrip("/") + "/", path.lstrip("/"))
        if url:
            parsed = urlparse(url)
            canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            return f"{tool_name}|{canonical_url}"
    if tool_name in _ROUTE_SCOPED_PROBES and isinstance(params_value, dict):
        url = str(params_value.get("url", "") or target_name).strip()
        parsed = urlparse(url)
        canonical_url = (
            f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            if parsed.netloc
            else url.split("?", 1)[0]
        )
        return (
            f"{tool_name}|{canonical_url}|{str(params_value.get('param', '') or '')}|"
            f"{str(params_value.get('location', '') or '')}"
        )
    if tool_name == "dom_xss_probe" and isinstance(params_value, dict):
        url = str(params_value.get("url", "") or target_name).strip()
        parsed = urlparse(url)
        canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        actions = params_value.get("actions", [])
        try:
            action_signature = json.dumps(actions, sort_keys=True, ensure_ascii=True) if actions else ""
        except TypeError:
            action_signature = str(actions)
        return (
            f"{tool_name}|{canonical_url}|{str(params_value.get('param', '') or '')}|"
            f"{action_signature}"
        )
    try:
        params_text = json.dumps(params_value, sort_keys=True, ensure_ascii=True)
    except TypeError:
        params_text = str(params_value)
    return f"{tool_name}|{target_name}|{params_text}"


def merge_steps(primary: list[dict], secondary: list[dict], limit: int = 8) -> list[dict]:
    """Merge ordered planner results while retaining the first canonical occurrence."""
    merged: list[dict] = []
    seen: set[str] = set()
    for item in [*primary, *secondary]:
        signature = step_signature(item)
        if signature in seen:
            continue
        seen.add(signature)
        merged.append(item)
        if len(merged) >= limit:
            break
    return merged


def heuristic_budget_remaining(next_steps: list[dict], tool_names: set[str], limit: int) -> bool:
    used = sum(1 for item in next_steps if str(item.get("tool", "")) in tool_names)
    return used < limit


def default_wordlist() -> str:
    import os

    seclists = "/usr/share/seclists/Discovery/Web-Content/common.txt"
    local = str(Path(__file__).resolve().parents[1] / ".tools" / "wordlists" / "common.txt")
    return seclists if os.path.isfile(seclists) else local


def render_step(tool_name: str, target: str, params: dict | None = None) -> dict:
    payload = {
        "tool": tool_name,
        "target": target,
        "params": params or {},
        "time_based": True,
    }
    if tool_name == "ffuf":
        payload["params"] = {"wordlist": default_wordlist()}
    return payload


def mcp_payload(method: str, params: dict[str, Any] | None = None) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params or {},
        },
        ensure_ascii=True,
    )


def render_mcp_probe_step(
    target: str,
    method: str = "initialize",
    params: dict[str, Any] | None = None,
) -> dict:
    request_params = params
    if method == "initialize" and request_params is None:
        request_params = {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "sage", "version": "0.1"},
        }
    return {
        "tool": "mcp_probe",
        "target": target,
        "params": {
            "jsonrpc_method": method,
            "payload": mcp_payload(method, request_params),
        },
        "time_based": True,
    }


def render_command_step(command: str, target: str, host_target: str, web_target: str) -> dict:
    target_kind = detect_target_spec(target).kind
    workdir = str(Path(target).expanduser().resolve()) if target_kind == "repo" else planner_commands.artifact_root(target)
    rendered_command = planner_commands.render_command_template(
        command,
        {
            "target": target,
            "host_target": host_target,
            "web_target": web_target,
            "artifact_root": planner_commands.artifact_root(target),
        },
    )
    return {
        "tool": "agent_shell",
        "target": target,
        "params": {"command": rendered_command, "workdir": workdir},
        "time_based": True,
    }


def render_structure(value: Any, context: dict[str, str]) -> Any:
    if isinstance(value, str):
        return planner_commands.render_command_template(value, context)
    if isinstance(value, dict):
        return {str(key): render_structure(item, context) for key, item in value.items()}
    if isinstance(value, list):
        return [render_structure(item, context) for item in value]
    return value


def render_http_request_step(
    request_payload: dict[str, Any],
    target: str,
    host_target: str,
    web_target: str,
) -> dict:
    context = {"target": target, "host_target": host_target, "web_target": web_target}
    request_cfg = render_structure(request_payload, context)
    request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
    request_cfg.setdefault("method", "GET")
    return {
        "tool": "http_request",
        "target": target,
        "params": request_cfg,
        "time_based": True,
    }


def render_burp_http_request_step(
    request_payload: dict[str, Any],
    target: str,
    host_target: str,
    web_target: str,
) -> dict:
    step = render_http_request_step(request_payload, target, host_target, web_target)
    step["tool"] = "burp_http_request"
    return step


def render_form_submit_step(
    request_payload: dict[str, Any],
    target: str,
    host_target: str,
    web_target: str,
) -> dict:
    context = {"target": target, "host_target": host_target, "web_target": web_target}
    request_cfg = render_structure(request_payload, context)
    request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
    return {
        "tool": "form_submit",
        "target": target,
        "params": request_cfg,
        "time_based": True,
    }


def render_browser_visit_step(
    request_payload: dict[str, Any],
    target: str,
    host_target: str,
    web_target: str,
) -> dict:
    context = {"target": target, "host_target": host_target, "web_target": web_target}
    request_cfg = render_structure(request_payload, context)
    request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
    return {
        "tool": "browser_visit",
        "target": target,
        "params": request_cfg,
        "time_based": True,
    }


def repo_recursive_dump_command(
    repo_root: str,
    total_byte_budget: int = 256_000,
    max_file_bytes: int = 128_000,
) -> str:
    """Build a deterministic, bounded repository dump command.

    The helper is self-contained so it also works when the scanned repository is the
    subprocess working directory and the SAGE source checkout is not on ``PYTHONPATH``.
    """
    repo = str(Path(repo_root).expanduser().resolve())
    budget = max(1, int(total_byte_budget))
    per_file = max(1, int(max_file_bytes))
    script = textwrap.dedent(
        f"""
        import os
        import stat
        import sys

        SKIP_DIRS = {tuple(sorted(SKIP_DIRS))!r}
        SCAN_SUFFIXES = {tuple(sorted(SCAN_SUFFIXES))!r}
        SCAN_FILE_NAMES = {tuple(sorted(SCAN_FILE_NAMES))!r}

        def looks_binary(data):
            if not data:
                return False
            if b"\\x00" in data:
                return True
            sample = data[:8192]
            controls = sum(byte < 32 and byte not in {{8, 9, 10, 12, 13}} for byte in sample)
            return controls / len(sample) > 0.30

        def find_and_dump_repository(root, budget, max_file_bytes):
            output = sys.stdout.buffer
            written = 0
            for dir_path, dir_names, file_names in os.walk(root, topdown=True, followlinks=False):
                dir_names[:] = sorted(
                    name for name in dir_names
                    if name not in SKIP_DIRS and not os.path.islink(os.path.join(dir_path, name))
                )
                for file_name in sorted(file_names):
                    path = os.path.join(dir_path, file_name)
                    if os.path.islink(path):
                        continue
                    suffix = os.path.splitext(file_name)[1].lower()
                    if suffix not in SCAN_SUFFIXES and file_name not in SCAN_FILE_NAMES:
                        continue
                    try:
                        file_stat = os.stat(path)
                        if not stat.S_ISREG(file_stat.st_mode) or file_stat.st_size > max_file_bytes:
                            continue
                        with open(path, "rb") as handle:
                            data = handle.read(max_file_bytes + 1)
                    except OSError:
                        continue
                    if not data or len(data) > max_file_bytes or looks_binary(data):
                        continue
                    rel_path = os.path.relpath(path, root).replace(os.sep, "/")
                    chunk = ("===== FILE: " + rel_path + " =====\\n").encode("utf-8") + data + b"\\n"
                    remaining = budget - written
                    if remaining <= 0:
                        return
                    output.write(chunk[:remaining])
                    written += min(len(chunk), remaining)
                    if written >= budget:
                        return

        find_and_dump_repository(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]))
        """
    ).strip()
    return " ".join(
        [
            "python3",
            "-c",
            shlex.quote(script),
            shlex.quote(repo),
            str(budget),
            str(per_file),
        ]
    )


def repo_recursive_dump_step(repo_root: str, rationale: str) -> dict:
    return {
        "tool": "agent_shell",
        "target": str(Path(repo_root).expanduser().resolve()),
        "params": {
            "command": repo_recursive_dump_command(repo_root),
            "workdir": str(Path(repo_root).expanduser().resolve()),
        },
        "time_based": True,
        "planner_source": "bootstrap",
        "planner_rationale": rationale,
    }
