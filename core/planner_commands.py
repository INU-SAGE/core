"""Shell-command classification and rendering helpers for the adaptive planner.

These decide whether an LLM-proposed ``command`` string should be treated as a real
shell action, whether it is low-value noise worth skipping, and how repo-oriented
commands map back to structured tools (``repo_index`` / ``symbol_search``). Pure
functions with no planner state, extracted from ``AdaptivePlannerSelfCorrection``.
"""

from __future__ import annotations

from pathlib import Path
import re
from string import Formatter
from typing import Any


def render_command_template(command: str, context: dict[str, str]) -> str:
    rendered = command
    formatter = Formatter()
    try:
        fields = [field_name for _, field_name, _, _ in formatter.parse(command) if field_name]
    except ValueError:
        fields = []
        for key in context:
            placeholder = "{" + key + "}"
            if placeholder in command:
                fields.append(key)
    for field_name in fields:
        if field_name not in context:
            continue
        rendered = rendered.replace("{" + field_name + "}", context[field_name])
    return rendered


def artifact_root(target: str) -> str:
    project_root = Path(__file__).resolve().parents[1]
    safe_target = str(target or "").replace("://", "_").replace("/", "_").replace(":", "_")
    return str(project_root / "artifacts" / safe_target / "poc")


def looks_like_shell_command(command: str) -> bool:
    text = str(command or "").strip()
    if not text:
        return False
    first = text.split()[0].strip().lower()
    allowed_prefixes = {
        "python",
        "python3",
        "bash",
        "sh",
        "zsh",
        "ls",
        "cat",
        "sed",
        "rg",
        "grep",
        "find",
        "pwd",
        "curl",
        "pytest",
        "node",
        "php",
        "env",
        "mkdir",
        "cp",
        "mv",
        "chmod",
        "touch",
        "head",
        "tail",
        "awk",
        "xxd",
        "./",
    }
    if first in allowed_prefixes or first.startswith("./"):
        return True
    return any(token in text for token in ("|", "&&", ";", ">", "<", "$(", "`"))


def is_low_value_shell_command(command: str, target_kind: str) -> bool:
    text = str(command or "").strip()
    lowered = text.lower()
    if not text:
        return True
    if "import requests" in lowered and ("requests.get(" in lowered or "requests.post(" in lowered):
        return True
    if target_kind != "repo":
        return False
    if lowered in {"ls", "pwd"}:
        return True
    if lowered.startswith("cd ") and "&&" not in lowered:
        return True
    if lowered.startswith("cd ") and "&& ls" in lowered and "sed " not in lowered and "cat " not in lowered and "python" not in lowered:
        return True
    if lowered.startswith("find ") and "cat " not in lowered and "sed " not in lowered and "python" not in lowered:
        return True
    if lowered.startswith("ls ") and "app.py" not in lowered and "aescrypto" not in lowered and "guestbook" not in lowered:
        return True
    return False


def normalize_repo_command_as_tool(command: str, repo_target: str) -> dict[str, Any] | None:
    text = str(command or "").strip()
    if not text:
        return None
    lowered = text.lower()
    if lowered == "repo_index" or lowered.startswith("repo_index "):
        return {
            "tool": "repo_index",
            "target": repo_target,
            "params": {},
            "time_based": True,
        }
    if lowered.startswith("symbol_search"):
        match = re.search(r"(?:--query|-q)\s+(['\"]?)(.+?)\1(?:\s|$)", text)
        if not match:
            parts = text.split(None, 2)
            if len(parts) >= 2 and not parts[1].startswith("/"):
                query = parts[1].strip().strip("'\"")
            else:
                query = ""
        else:
            query = match.group(2).strip()
        if query:
            return {
                "tool": "symbol_search",
                "target": repo_target,
                "params": {"query": query},
                "time_based": True,
            }
    return None
