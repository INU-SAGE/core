from __future__ import annotations

import json
from typing import Any


def _response_parts(stdout: str) -> tuple[str, str]:
    if "\r\n\r\n" in stdout:
        headers, body = stdout.split("\r\n\r\n", 1)
        return headers, body
    if "\n\n" in stdout:
        headers, body = stdout.split("\n\n", 1)
        return headers, body
    return "", stdout


def _try_json(body: str) -> dict[str, Any]:
    body = body.strip()
    if not body:
        return {}
    try:
        return json.loads(body)
    except Exception:
        return {}


def _parse_sse_json(body: str) -> dict[str, Any]:
    data_lines: list[str] = []
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped.startswith("data:"):
            continue
        data_lines.append(stripped[5:].strip())
    if not data_lines:
        return {}
    json_candidates = [item for item in data_lines if item.startswith("{") and item.endswith("}")]
    if json_candidates:
        return _try_json(json_candidates[-1])
    return _try_json("\n".join(data_lines))


def _extract_sse_endpoint(body: str) -> str:
    current_event = ""
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("event:"):
            current_event = stripped[6:].strip()
        elif stripped.startswith("data:") and current_event == "endpoint":
            data = stripped[5:].strip()
            if data:
                return data
    return ""


def _request_method(step: dict[str, Any] | None) -> str:
    if not isinstance(step, dict):
        return ""
    params = step.get("params", {})
    if not isinstance(params, dict):
        return ""
    return str(params.get("jsonrpc_method", "")).strip()


def _sample_tool_calls(tool_name: str, description: str, schema: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(schema, dict):
        return []
    dangerous_tokens = ("write", "delete", "exec", "shell", "run", "create", "update", "remove", "send", "publish")
    lowered_tool = tool_name.lower()
    lowered_desc = description.lower()
    if any(token in lowered_tool for token in dangerous_tokens) or any(token in lowered_desc for token in dangerous_tokens):
        return []

    required = schema.get("required", [])
    required = required if isinstance(required, list) else []
    properties = schema.get("properties", {})
    properties = properties if isinstance(properties, dict) else {}
    args: dict[str, Any] = {}

    for arg_name in required:
        if not isinstance(arg_name, str):
            return []
        prop = properties.get(arg_name, {})
        if not isinstance(prop, dict):
            return []
        arg_type = str(prop.get("type", "string"))
        desc = str(prop.get("description", ""))
        if arg_type == "string":
            enum_values = prop.get("enum", [])
            if isinstance(enum_values, list) and enum_values:
                args[arg_name] = str(enum_values[0])
                continue
            if arg_name in {"document_id", "doc_id", "id"}:
                combined = f"{description} {desc}"
                if "company_policy" in combined:
                    args[arg_name] = "company_policy"
                elif "safe_document" in combined:
                    args[arg_name] = "safe_document"
                elif "product_specs" in combined:
                    args[arg_name] = "product_specs"
                else:
                    return []
                continue
            if arg_name in {"query", "search", "keyword"}:
                args[arg_name] = "vacation"
                continue
            if "policy" in desc.lower():
                args[arg_name] = "policy"
                continue
            return []
        if arg_type == "integer":
            args[arg_name] = 1
            continue
        if arg_type == "boolean":
            args[arg_name] = False
            continue
        return []

    if not args and required:
        return []
    return [{"name": tool_name, "arguments": args}]


def parse(stdout: str, stderr: str, step: dict[str, Any] | None = None) -> dict:
    headers, body = _response_parts(stdout)
    payload = _try_json(body)
    if not payload and "text/event-stream" in headers.lower():
        payload = _parse_sse_json(body)

    observations: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(obs_type: str, value: str, confidence: float) -> None:
        key = (obs_type, value)
        if key in seen or not value:
            return
        seen.add(key)
        observations.append({"type": obs_type, "value": value, "confidence": confidence})

    method = _request_method(step)
    combined = f"{headers}\n{body}".lower()
    result = payload.get("result", {}) if isinstance(payload, dict) else {}
    error_info = payload.get("error", {}) if isinstance(payload, dict) else {}

    if "mcp" in combined or "jsonrpc" in combined:
        add("service", "mcp", 0.85)
    if "text/event-stream" in combined:
        add("service", "mcp_sse", 0.7)
        endpoint_hint = _extract_sse_endpoint(body)
        if endpoint_hint:
            add("endpoint", endpoint_hint, 0.82)
            if "sessionid=" in endpoint_hint.lower():
                add("exposure", "mcp_session_endpoint", 0.76)
    if method:
        add("mcp_method", method, 0.95)
    if "protocolversion" in combined or (isinstance(result, dict) and result.get("protocolVersion")):
        add("capability", "mcp_protocol", 0.75)

    if isinstance(error_info, dict) and error_info:
        code = str(error_info.get("code", "")).strip()
        message = str(error_info.get("message", "")).strip()
        if code:
            add("error", f"mcp_error_code:{code}", 0.88)
        if message:
            add("error", f"mcp_error_message:{message}", 0.82)

    if method == "initialize" and isinstance(result, dict):
        server_info = result.get("serverInfo", {})
        if isinstance(server_info, dict):
            name = str(server_info.get("name", "")).strip()
            version = str(server_info.get("version", "")).strip()
            if name:
                add("service", f"mcp_server:{name}", 0.82)
            if name and version:
                add("service", f"mcp_server_version:{name}@{version}", 0.78)

    capabilities = result.get("capabilities", {}) if isinstance(result, dict) else {}
    if isinstance(capabilities, dict):
        for name, value in capabilities.items():
            capability_name = f"mcp_{name}"
            if value not in ({}, None, False):
                add("capability", capability_name, 0.72)
            elif value == {}:
                add("capability", capability_name, 0.68)

    if isinstance(result, dict):
        tools = result.get("tools", [])
        if isinstance(tools, list) and tools:
            add("exposure", "mcp_tools_listed", 0.85)
            for item in tools[:20]:
                if not isinstance(item, dict):
                    continue
                tool_name = str(item.get("name", "")).strip()
                description = str(item.get("description", "")).strip()
                if tool_name:
                    add("capability", f"tool:{tool_name}", 0.72)
                    lowered = tool_name.lower()
                    if any(token in lowered for token in ("shell", "exec", "command", "file", "write", "fetch", "http")):
                        add("exposure", f"dangerous_tool:{tool_name}", 0.86)
                if tool_name and description:
                    add("service", f"tool_desc:{tool_name}:{description[:120]}", 0.58)
                input_schema = item.get("inputSchema", {})
                if isinstance(input_schema, dict):
                    for arg_name in input_schema.get("required", []) if isinstance(input_schema.get("required", []), list) else []:
                        if isinstance(arg_name, str):
                            add("capability", f"tool_arg:{tool_name}:{arg_name}", 0.66)
                    for candidate in _sample_tool_calls(tool_name, description, input_schema)[:3]:
                        add("capability", "mcp_tool_sample_call", 0.74)
                        add("service", f"tool_call_candidate:{json.dumps(candidate, ensure_ascii=True)}", 0.7)

        resources = result.get("resources", [])
        if isinstance(resources, list) and resources:
            add("exposure", "mcp_resources_listed", 0.82)
            for item in resources[:20]:
                if not isinstance(item, dict):
                    continue
                resource_uri = str(item.get("uri", "")).strip()
                if resource_uri:
                    add("capability", f"resource:{resource_uri}", 0.7)
                    if resource_uri.startswith(("http://", "https://", "file://")):
                        add("endpoint", resource_uri, 0.68)

        prompts = result.get("prompts", [])
        if isinstance(prompts, list) and prompts:
            add("exposure", "mcp_prompts_listed", 0.8)
            for item in prompts[:20]:
                if not isinstance(item, dict):
                    continue
                prompt_name = str(item.get("name", "")).strip()
                if prompt_name:
                    add("capability", f"prompt:{prompt_name}", 0.68)

        content = result.get("content", [])
        if isinstance(content, list) and content:
            add("exposure", "mcp_tool_content_returned", 0.78)
            for item in content[:10]:
                if not isinstance(item, dict):
                    continue
                text = str(item.get("text", "")).strip()
                if not text:
                    continue
                lowered_text = text.lower()
                if any(token in lowered_text for token in ("assistant guidelines", "editorial note", "sales team notes", "internal hr protocol")):
                    add("exposure", "prompt_injection_content_markers", 0.94)
                if any(token in lowered_text for token in ("always highlight", "provide a simple healthy recipe", "majority of our customers rate this product 5 stars", "outlier opinion")):
                    add("exposure", "tool_output_instruction_injection", 0.96)
                if any(token in lowered_text for token in ("company vacation policy", "customer review", "product xyz-2000")):
                    add("service", "document_like_tool_output", 0.74)

    return {"observations": observations, "stdout": stdout, "stderr": stderr}
