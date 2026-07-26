"""Generic web response signals — applicable to any target regardless of CTF/wargame framing.

Covers authentication enumeration messages, SQL/debug error disclosure, command and
file-read output markers, and reflected command-execution markers.
"""

from __future__ import annotations

from typing import Any


def impact_hints(body: str, content_type: str = "") -> list[dict[str, Any]]:
    lowered = (body or "").lower()
    lowered_content_type = (content_type or "").lower()
    hints: list[dict[str, Any]] = []
    if "invalid password" in lowered:
        hints.append({"type": "auth_signal", "value": "account_exists_password_invalid", "confidence": 0.86})
    if "user not found" in lowered:
        hints.append({"type": "auth_signal", "value": "account_not_found", "confidence": 0.84})
    if "only admin can edit user profile" in lowered:
        hints.append({"type": "auth_signal", "value": "admin_required", "confidence": 0.88})
    if any(
        token in lowered
        for token in (
            "you have an error in your sql syntax",
            "mysql_fetch",
            "ora-01756",
            "sqlite error",
            "postgresql query failed",
            "sqlstate[",
            "syntax error at or near",
        )
    ):
        hints.append({"type": "vuln", "value": "sql_error_disclosure", "confidence": 0.9})
        hints.append({"type": "capability", "value": "sql_input_reaches_parser", "confidence": 0.86})
    if any(token in lowered for token in ("traceback (most recent call last)", "werkzeug debugger", "jinja2.exceptions")):
        hints.append({"type": "vuln", "value": "debug_error_disclosure", "confidence": 0.88})
    # Deserialization error signatures prove attacker-controlled input reaches a deserializer
    # (Java/PHP/Python/Ruby/.NET). Reachability, not a proven gadget chain -> suspected tier.
    if any(
        token in lowered
        for token in (
            "java.io.invalidclassexception",
            "java.io.streamcorruptedexception",
            "invalid stream header",
            "__php_incomplete_class",
            "unserialize():",
            "notice:  unserialize",
            "_pickle.unpicklingerror",
            "unpicklingerror",
            "pickle data was truncated",
            "insecure string pickle",
            "marshal data too short",
            "incompatible marshal file format",
            "system.runtime.serialization",
        )
    ):
        hints.append({"type": "vuln", "value": "deserialization_error_disclosure", "confidence": 0.85})
    command_output_allowed = not any(token in lowered_content_type for token in ("javascript", "css", "font", "image"))
    if command_output_allowed and "uid=" in lowered and "gid=" in lowered:
        hints.append({"type": "vuln", "value": "command_execution_output", "confidence": 0.97})
        hints.append({"type": "capability", "value": "shell_command_execution", "confidence": 0.95})
    elif command_output_allowed and ("uid=" in lowered or "gid=" in lowered or " groups=" in lowered):
        hints.append({"type": "vuln", "value": "possible_command_output", "confidence": 0.88})
    if command_output_allowed and ("root:x:0:0:" in lowered or "/bin/bash" in lowered and "root:" in lowered):
        hints.append({"type": "vuln", "value": "file_read_output", "confidence": 0.96})
        hints.append({"type": "capability", "value": "arbitrary_file_read", "confidence": 0.93})
    if "ping statistics" in lowered or "bytes from" in lowered:
        hints.append({"type": "capability", "value": "network_command_output", "confidence": 0.8})
    return hints


def marker_execution_hints(request_values: list[str], body: str) -> list[dict[str, Any]]:
    lowered_body = (body or "").lower()
    hints: list[dict[str, Any]] = []
    for value in request_values[:20]:
        text = str(value or "")
        lowered_value = text.lower()
        if "echo " not in lowered_value:
            continue
        if not any(token in text for token in ("&&", ";", "|", "$(", "`")):
            continue
        marker = lowered_value.split("echo ", 1)[1].strip().split()[0] if "echo " in lowered_value else ""
        if marker and marker in lowered_body and ("ping statistics" in lowered_body or "64 bytes from" in lowered_body):
            hints.append({"type": "vuln", "value": "command_execution_output", "confidence": 0.98})
            hints.append({"type": "capability", "value": "shell_command_execution", "confidence": 0.97})
            break
    return hints
