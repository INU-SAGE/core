from __future__ import annotations

import json


def _response_parts(stdout: str) -> tuple[str, str]:
    if "\r\n\r\n" in stdout:
        headers, body = stdout.split("\r\n\r\n", 1)
        return headers, body
    if "\n\n" in stdout:
        headers, body = stdout.split("\n\n", 1)
        return headers, body
    return "", stdout


def _try_json(body: str) -> dict:
    body = body.strip()
    if not body:
        return {}
    try:
        return json.loads(body)
    except Exception:
        return {}


def parse(stdout: str, stderr: str) -> dict:
    headers, body = _response_parts(stdout)
    payload = _try_json(body)
    observations: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(obs_type: str, value: str, confidence: float) -> None:
        key = (obs_type, value)
        if key in seen:
            return
        seen.add(key)
        observations.append({"type": obs_type, "value": value, "confidence": confidence})

    combined = f"{headers}\n{body}".lower()
    result = payload.get("result", {}) if isinstance(payload, dict) else {}

    if "mcp" in combined or "jsonrpc" in combined:
        add("service", "mcp", 0.85)
    if "text/event-stream" in combined:
        add("service", "mcp_sse", 0.7)
    if "protocolversion" in combined or result.get("protocolVersion"):
        add("capability", "mcp_protocol", 0.75)

    capabilities = result.get("capabilities", {}) if isinstance(result, dict) else {}
    if isinstance(capabilities, dict):
        for name, value in capabilities.items():
            if value not in ({}, None, False):
                add("capability", f"mcp_{name}", 0.72)
            elif value == {}:
                add("capability", f"mcp_{name}", 0.68)

    tools = result.get("tools", []) if isinstance(result, dict) else []
    if isinstance(tools, list) and tools:
        add("exposure", "mcp_tools_listed", 0.85)
        for item in tools[:10]:
            if not isinstance(item, dict):
                continue
            tool_name = str(item.get("name", "")).strip()
            if tool_name:
                add("capability", f"tool:{tool_name}", 0.7)

    return {"observations": observations, "stdout": stdout, "stderr": stderr}
