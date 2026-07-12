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
from typing import Any

from sage.core import planner_commands
from sage.targets import detect_target_spec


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


def repo_recursive_dump_command(repo_root: str) -> str:
    repo = shlex.quote(str(Path(repo_root).expanduser().resolve()))
    return (
        f"find {repo} "
        "\\( -path '*/.git/*' -o -path '*/__pycache__/*' -o -name '*.pyc' \\) -prune -o "
        "-type f -print | sort | "
        "while read -r f; do "
        "printf '===== FILE: %s =====\\n' \"$f\"; "
        "cat \"$f\"; "
        "printf '\\n'; "
        "done"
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
