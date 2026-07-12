from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import difflib
import json
import os
from pathlib import Path
import re
import shutil
from typing import Callable
from urllib.parse import urljoin, urlparse
from uuid import uuid4

from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.core.budget import CandidateCRSBudget
from sage.core.plan_executor import ExecState, PlanExecutor
from sage.core.candidates import CandidateQueue
from sage.core.offline import build_offline_focus_bundle, write_candidate_files
from sage.core.policy import SafetyApprovalGate
from sage.core.scheduler import Scheduler
from sage.core.scope_guard import ScopeGuard
from sage.core.oob_payloads import build_oob_findings
from sage.core.identity import identities_from_config
from sage.execution import signal_packs
from sage.execution.oob_collaborator import OOBListener
from sage.execution.runner import ExecutionRuntime
from sage.memory.kg import KnowledgeGraph
from sage.memory.evidence_store import EvidenceStore
from sage.registry.loader import load_tools_manifest
from sage.reporting.report_html import build_html_report
from sage.reporting.report_md import build_markdown_report
from sage.core.verifier import VerificationJudge
from sage.handoff.models import (
    AffectedSurface,
    BaselineObservation,
    DataFlow,
    EvidenceRef,
    ExploitabilityConditions,
    FinalRecommendation,
    FindingCandidate,
    FlowEndpoint,
    FlowSanitizer,
    ImpactAnalysis,
    PocPlan,
    PocPreconditions,
    PocResult,
    RecommendedPocPlan,
    SafetyConstraints,
    SecurityControls,
    TestContext,
    TestObservation,
    ValidationDecision,
    utc_now_iso,
)
from sage.handoff.store import HandoffStore
from sage.handoff.validator import HandoffValidator, ValidationStatus
from sage.targets import detect_target_spec
from sage.utils.io import read_text
from sage.utils.io import write_text
from sage.utils.logger import get_logger


@dataclass
class RunConfig:
    """Bundles the per-run mode and behavior flags for a single orchestrator run.

    Keeping these together (instead of threading a dozen loose parameters through
    every internal helper) is the seed of a mode-as-object design: offline/wargame/
    poc/handoff behavior can be derived from one object rather than scattered flags.
    """

    force: bool = False
    resume: bool = False
    scenario: str = "default"
    scope_allowlist: list[str] = field(default_factory=list)
    scan_mode: str = "balanced"
    instruction: str = ""
    handoff_enabled: bool = False
    handoff_dir: str | Path = field(default_factory=lambda: Path("artifacts") / "handoff")
    no_auto_poc: bool = False
    wargame_mode: bool = False
    max_candidates: int | None = None
    llm_budget_usd: float | None = None
    identities: list[dict] = field(default_factory=list)
    dynamic_instruction_provider: Callable[[], str] | None = None

_KNOWN_VALUE_PATTERNS = (
    re.compile(r"(flag\{[^}]+\})", re.IGNORECASE),
    re.compile(r"(?i)\b(rand_key|password|secret|token|salt)\b.{0,80}"),
)


@dataclass
class SAGECoreOrchestrator:
    profile: str = "safe"
    planner: AdaptivePlannerSelfCorrection = field(default_factory=AdaptivePlannerSelfCorrection)
    policy: SafetyApprovalGate = field(default_factory=SafetyApprovalGate)
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    scheduler: Scheduler = field(default_factory=Scheduler)
    runtime: ExecutionRuntime = field(default_factory=ExecutionRuntime)
    kg: KnowledgeGraph = field(default_factory=KnowledgeGraph)
    evidence: EvidenceStore = field(default_factory=EvidenceStore)

    @staticmethod
    def _safe_target(target: str) -> str:
        return target.replace("://", "_").replace("/", "_").replace(":", "_")

    @classmethod
    def _target_root_dir(cls, project_root: Path, target: str) -> Path:
        return project_root / "artifacts" / cls._safe_target(target)

    @staticmethod
    def _next_run_dir(target_root: Path) -> Path:
        existing = []
        for child in target_root.iterdir() if target_root.exists() else []:
            if not child.is_dir() or not child.name.startswith("run-"):
                continue
            try:
                existing.append(int(child.name.split("-")[-1]))
            except ValueError:
                continue
        next_idx = (max(existing) + 1) if existing else 1
        return target_root / f"run-{next_idx:03d}"

    @staticmethod
    def _latest_run_dir(target_root: Path) -> Path | None:
        latest = target_root / "latest"
        if latest.exists():
            return latest
        runs = sorted(
            [child for child in target_root.iterdir() if child.is_dir() and child.name.startswith("run-")],
            key=lambda item: item.name,
        ) if target_root.exists() else []
        return runs[-1] if runs else None

    @staticmethod
    def _sync_latest_dir(target_root: Path, out_dir: Path, file_names: list[str]) -> None:
        latest_path = target_root / "latest"
        write_text(str(latest_path / "pointer.txt"), out_dir.name)
        for name in file_names:
            src = out_dir / name
            if src.exists():
                dst = latest_path / name
                if src.is_dir():
                    if dst.exists():
                        shutil.rmtree(dst)
                    shutil.copytree(src, dst)
                else:
                    write_text(str(dst), read_text(str(src)))

    @staticmethod
    def _build_claims(step: dict, evidence_id: str, observations: list[dict]) -> list[dict]:
        claims: list[dict] = []
        tool = step.get("tool", "unknown")
        for obs in observations:
            claims.append(
                {
                    "claim_id": f"clm-{uuid4().hex[:10]}",
                    "kind": "observation_claim",
                    "tool": tool,
                    "statement": f"{obs.get('type')}={obs.get('value')}",
                    "confidence": obs.get("confidence", 0.5),
                    "evidence_links": [evidence_id],
                    "status": "supported",
                }
            )
        return claims

    @staticmethod
    def _step_signature(step: dict) -> str:
        tool = str(step.get("tool", ""))
        target = str(step.get("target", ""))
        params = step.get("params", {})
        if tool == "http_request" and isinstance(params, dict):
            method = str(params.get("method", "GET")).upper()
            url = str(params.get("url", "") or "").strip()
            path = str(params.get("path", "") or "").strip()
            if not url and path:
                if path.startswith(("http://", "https://")):
                    url = path
                else:
                    url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            if url:
                parsed = urlparse(url)
                canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
                query_params = params.get("params", {})
                body_data = params.get("data", {})
                json_body = params.get("json", {})
                signature_payload = {
                    "method": method,
                    "url": canonical_url,
                    "headers": params.get("headers", {}),
                    "params": query_params if isinstance(query_params, dict) else query_params,
                    "data": body_data if isinstance(body_data, dict) else body_data,
                    "json": json_body if isinstance(json_body, dict) else json_body,
                }
                try:
                    params_text = json.dumps(signature_payload, sort_keys=True, ensure_ascii=True)
                except TypeError:
                    params_text = str(signature_payload)
                return f"{tool}|{params_text}"
        if tool == "browser_visit" and isinstance(params, dict):
            url = str(params.get("url", "") or "").strip()
            path = str(params.get("path", "") or "").strip()
            if not url and path:
                url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            if url:
                parsed = urlparse(url)
                canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
                return f"{tool}|{canonical_url}"
        try:
            params_text = json.dumps(params, sort_keys=True, ensure_ascii=True)
        except TypeError:
            params_text = str(params)
        return f"{tool}|{target}|{params_text}"

    @staticmethod
    def _is_multi_instance_tool(tool_name: str) -> bool:
        return tool_name in {"http_request", "form_submit", "browser_visit", "agent_shell", "mcp_probe", "differential_probe", "oob_probe", "misconfig_probe", "authz_probe", "dom_xss_probe"}

    def _configure_identities(self, identities: list[dict]) -> None:
        """Load operator-provided identities onto the HTTP runner for the access-control probe.

        Credentials are held only on the runner (not in steps/evidence), so session tokens are
        never persisted. Silently ignored if the runtime has no HTTP runner.
        """
        http_runner = getattr(self.runtime, "http", None)
        parsed = identities_from_config(identities)
        if http_runner is not None:
            http_runner.identities = parsed
        # Flag (name only, no credentials) so the planner emits access-control probes only when
        # identities are actually configured.
        if parsed:
            os.environ["SAGE_AUTHZ_ENABLED"] = "1"
        else:
            os.environ.pop("SAGE_AUTHZ_ENABLED", None)

    def _configure_browser(self) -> None:
        """Flag browser availability (so the planner only emits DOM-XSS probes when they can
        run) and wire an escalation LLM onto the browser runner when one is configured.

        The LLM only *proposes* context-tailored XSS payloads; execution stays deterministically
        confirmed, so this cannot add false positives. Left unset (heuristic-only) when offline
        or no LLM is configured."""
        try:
            import playwright.sync_api  # noqa: F401

            os.environ["SAGE_BROWSER_ENABLED"] = "1"
        except Exception:
            os.environ.pop("SAGE_BROWSER_ENABLED", None)
            return

        browser_runner = getattr(self.runtime, "browser", None)
        if browser_runner is None:
            return
        offline = os.environ.get("SAGE_OFFLINE_MODE", "").strip().lower() in {"1", "true", "yes", "on"}
        no_calls = str(os.environ.get("SAGE_MAX_LLM_CALLS", "")).strip() == "0"
        configured = any(
            key.startswith("SAGE_ESCALATE_LLM_") or key.startswith("SAGE_LLM_") for key in os.environ
        )
        if offline or no_calls or not configured:
            browser_runner.llm = None
            return
        try:
            from sage.llm.client import LLMClient

            browser_runner.llm = LLMClient.from_env("SAGE_ESCALATE_LLM", fallback_prefix="SAGE_LLM")
        except Exception:
            browser_runner.llm = None

    def _start_oob_listener(self) -> tuple[OOBListener | None, str]:
        """Start the out-of-band collaborator for this run.

        Active OOB probing is high-risk, so it only runs under the ``exploit`` profile
        (matching the policy gate). ``SAGE_OOB_DISABLE`` opts out; ``SAGE_OOB_BASE_URL``
        points probes at an external collaborator instead of the local listener (whose
        callbacks are then correlated out of band, so no local listener is started).
        """
        if os.environ.get("SAGE_OOB_DISABLE", "").strip().lower() in {"1", "true", "yes", "on"}:
            return None, ""
        if self.profile != "exploit":
            return None, ""
        external = os.environ.get("SAGE_OOB_BASE_URL", "").strip()
        if external:
            return None, external.rstrip("/")
        try:
            listener = OOBListener().start()
        except OSError:
            return None, ""
        return listener, listener.base_url

    def _correlate_oob(self, *, listener: OOBListener, target: str) -> None:
        """Match sent OOB probe tokens against received callbacks and record confirmed findings.

        Reads every ``oob_probe`` observation from the evidence store, asks the listener which
        tokens called back, and writes an ``oob_finding`` evidence entry per confirmed class so
        the deterministic confirmation layer surfaces it like any other finding.
        """
        probes = [
            obs
            for item in self.evidence.to_list()
            for obs in (item.get("observations", []) or [])
            if str(obs.get("type", "")) == "oob_probe"
        ]
        if not probes:
            return
        tokens = [str(obs.get("token", "")) for obs in probes if obs.get("token")]
        received = listener.received_tokens(tokens)
        findings = build_oob_findings(probes, received)
        if not findings:
            return
        observations = [
            {
                "type": "oob_finding",
                "value": finding["vuln_class"],
                "status": finding["status"],
                "confidence": finding["confidence"],
                "rationale": finding["rationale"],
                "signals": finding["signals"],
            }
            for finding in findings
        ]
        step = {"tool": "oob_correlation", "target": target}
        result = {
            "runner": "builtin",
            "exit_code": 0,
            "stdout": f"OOB callbacks confirmed: {', '.join(f['vuln_class'] for f in findings)}",
            "stderr": "",
        }
        self.evidence.add(step, result, observations)

    @staticmethod
    def _verification_driven_max_loops() -> int:
        raw = str(os.environ.get("SAGE_VERIFY_DRIVEN_MAX_LOOPS", "2")).strip()
        try:
            return max(0, min(int(raw), 5))
        except Exception:
            return 2

    @staticmethod
    def _verification_llm_configured() -> bool:
        prefixes = (
            "SAGE_VERIFY_LLM",
            "SAGE_REVIEW_PRIMARY_LLM",
            "SAGE_REVIEW_SECONDARY_LLM",
            "SAGE_POC_LLM",
        )
        suffixes = ("BASE_URL", "MODEL", "API_KEY", "PROVIDER", "TIMEOUT_SEC")
        env = os.environ
        return any(f"{prefix}_{suffix}" in env for prefix in prefixes for suffix in suffixes)

    @staticmethod
    def _allow_unscoped_risky_mode() -> bool:
        return os.environ.get("SAGE_ALLOW_UNSCOPED_RISKY", "").strip().lower() in {"1", "true", "yes", "on"}

    @staticmethod
    def _is_loopback_web_target(target: str) -> bool:
        spec = detect_target_spec(target)
        if spec.kind != "web":
            return False
        parsed = urlparse(spec.normalized)
        return (parsed.hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}

    @staticmethod
    def _risk_mode_requires_explicit_scope(
        profile: str,
        handoff_enabled: bool,
        no_auto_poc: bool,
        wargame_mode: bool,
    ) -> bool:
        if str(profile or "").strip().lower() == "exploit":
            return True
        if wargame_mode:
            return True
        if handoff_enabled and not no_auto_poc:
            return True
        return False

    def _enforce_risky_scope_requirement(
        self,
        target: str,
        final_scope: list[str],
        cfg: RunConfig,
    ) -> None:
        if not self._risk_mode_requires_explicit_scope(
            profile=self.profile,
            handoff_enabled=cfg.handoff_enabled,
            no_auto_poc=cfg.no_auto_poc,
            wargame_mode=cfg.wargame_mode,
        ):
            return
        spec = detect_target_spec(target)
        if spec.kind != "web" or self._is_loopback_web_target(target):
            return
        if final_scope or self._allow_unscoped_risky_mode():
            return
        raise RuntimeError(
            "explicit --scope is required for exploit, wargame, or automatic PoC execution against a remote web target"
        )

    @staticmethod
    def _verification_followup_instruction(verification: dict) -> str:
        next_actions = [str(item).strip() for item in (verification.get("next_actions", []) or []) if str(item).strip()]
        reason = str(verification.get("reason", "") or "").strip()
        parts = ["Use verification feedback to plan the next highest-signal validation steps."]
        if reason:
            parts.append(f"Verification reason: {reason}")
        if next_actions:
            parts.append("Required follow-up actions:")
            parts.extend(f"- {item}" for item in next_actions[:5])
        return "\n".join(parts)

    @staticmethod
    def _extract_known_values(evidence: EvidenceStore) -> list[str]:
        values: list[str] = []
        for item in evidence.to_list():
            stdout = str(item.get("stdout", "") or "")
            for pattern in _KNOWN_VALUE_PATTERNS:
                for match in pattern.findall(stdout):
                    text = match if isinstance(match, str) else " ".join(part for part in match if part)
                    text = str(text).strip()
                    if text and text not in values:
                        values.append(text[:180])
                        if len(values) >= 8:
                            return values
            for obs in item.get("observations", []) or []:
                value = str(obs.get("value", "") or "").strip()
                if any(token in value.lower() for token in ("flag", "password", "secret", "token", "rand_key", "salt")):
                    if value not in values:
                        values.append(value[:180])
                        if len(values) >= 8:
                            return values
        return values

    @staticmethod
    def _has_dynamic_execution_evidence(evidence: EvidenceStore) -> bool:
        helper = getattr(VerificationJudge, "_has_dynamic_validation_evidence", None)
        if callable(helper):
            return bool(helper(evidence))
        for item in evidence.to_list():
            step = item.get("step", {}) or {}
            tool = str(step.get("tool", "") or "")
            exit_code = int(item.get("exit_code", 0) or 0)
            stdout = str(item.get("stdout", "") or "").strip()
            if exit_code != 0:
                continue
            if tool in {"http_request", "form_submit", "browser_visit"} and stdout:
                return True
            if tool == "agent_shell":
                command = str((step.get("params", {}) or {}).get("command", "") or "")
                if any(token in command for token in ("python", "curl", "solve.py", "exploit")) and stdout:
                    return True
        return False

    @staticmethod
    def _exploit_phase(evidence: EvidenceStore) -> str:
        items = evidence.to_list()
        has_repo = any((item.get("step", {}) or {}).get("tool") in {"repo_index", "symbol_search"} for item in items)
        has_values = any(any(token in str(item.get("stdout", "")).lower() for token in ("password", "secret", "rand_key", "salt", "token")) for item in items)
        has_poc_script = any("solve.py" in str((item.get("step", {}) or {}).get("params", {}).get("command", "")) for item in items)
        has_dynamic = SAGECoreOrchestrator._has_dynamic_execution_evidence(evidence)
        if not has_repo:
            return "read_code"
        if not has_values:
            return "extract_values"
        if not has_poc_script:
            return "build_payload"
        if not has_dynamic:
            return "execute_poc"
        return "validate_response"

    def _verification_handoff_payload(self, verification: dict) -> dict:
        return {
            "goal": "Continue from Claude review into concrete Codex execution.",
            "profile": self.profile,
            "phase": self._exploit_phase(self.evidence),
            "execution_required": True,
            "reason": str(verification.get("reason", "") or "").strip(),
            "next_actions": [str(item).strip() for item in (verification.get("next_actions", []) or []) if str(item).strip()][:6],
            "known_values": self._extract_known_values(self.evidence),
            "must_not_stop_at_static_analysis": True,
        }

    @staticmethod
    def _handoff_target_type(target: str) -> str:
        lowered = str(target or "").lower()
        if "mcp" in lowered:
            return "mcp"
        if lowered.startswith(("http://", "https://")):
            return "web"
        if Path(str(target or "")).expanduser().exists():
            return "repo"
        return "unknown"

    @staticmethod
    def _risk_from_confidence(confidence: float) -> str:
        if confidence >= 0.9:
            return "critical"
        if confidence >= 0.75:
            return "high"
        if confidence >= 0.5:
            return "medium"
        if confidence >= 0.25:
            return "low"
        return "info"

    @staticmethod
    def _vuln_class_from_value(value: str) -> str:
        lowered = str(value or "").lower()
        if "xss" in lowered:
            return "XSS"
        if "sqli" in lowered or "sql" in lowered:
            return "SQLi"
        if "lfi" in lowered or "file_read" in lowered:
            return "LFI"
        if "ssrf" in lowered:
            return "SSRF"
        if "idor" in lowered:
            return "IDOR"
        if "csrf" in lowered:
            return "CSRF"
        if "rce" in lowered or "command" in lowered or "shell" in lowered:
            return "RCE"
        if "info" in lowered or "leak" in lowered:
            return "InfoLeak"
        return "Other"

    @staticmethod
    def _next_handoff_id(store: HandoffStore) -> str:
        highest = 0
        for path in store.list_handoffs():
            name = path.name
            if not name.startswith("SAGE-FINDING-"):
                continue
            try:
                highest = max(highest, int(name.rsplit("-", 1)[1]))
            except ValueError:
                continue
        return f"SAGE-FINDING-{highest + 1:04d}"

    @staticmethod
    def _handoff_id_at(base_id: str, offset: int) -> str:
        try:
            prefix, number = base_id.rsplit("-", 1)
            return f"{prefix}-{int(number) + offset:04d}"
        except Exception:
            return f"{base_id}-{offset + 1}"

    @staticmethod
    def _request_surface(step: dict, target: str) -> tuple[str | None, str, str | None]:
        params = step.get("params", {}) if isinstance(step.get("params", {}), dict) else {}
        route = None
        if params.get("url"):
            route = str(params.get("url"))
        elif params.get("path"):
            route = str(params.get("path"))
        method = str(params.get("method", "unknown")) if params else "unknown"
        parameter = None
        for key in ("params", "data", "json"):
            mapping = params.get(key)
            if isinstance(mapping, dict) and mapping:
                parameter = str(next(iter(mapping.keys())))
                break
        return route or target, method, parameter

    @staticmethod
    def _obs_values(observations: list[dict], obs_type: str) -> list[str]:
        values: list[str] = []
        for obs in observations:
            if str(obs.get("type", "")) == obs_type:
                value = str(obs.get("value", "") or "").strip()
                if value:
                    values.append(value)
        return values

    @staticmethod
    def _candidate_signal_from_observations(step: dict, observations: list[dict], stdout: str) -> list[dict]:
        signals: list[dict] = []
        obs_types = {str(obs.get("type", "")) for obs in observations}
        obs_text = " ".join(str(obs.get("value", "") or "") for obs in observations).lower()
        stdout_lower = str(stdout or "").lower()

        for obs in observations:
            obs_type = str(obs.get("type", "") or "")
            value = str(obs.get("value", "") or "unknown")
            confidence = float(obs.get("confidence", 0.5) or 0.5)
            if obs_type == "vuln":
                signals.append(
                    {
                        "class": SAGECoreOrchestrator._vuln_class_from_value(value),
                        "confidence": max(confidence, 0.72),
                        "summary": f"positive vulnerability signal: {value}",
                        "why": f"Tool or runtime output reported a vulnerability signal: {value}.",
                    }
                )
            elif obs_type == "exposure":
                signals.append(
                    {
                        "class": "InfoLeak",
                        "confidence": max(confidence, 0.65),
                        "summary": f"exposure signal: {value}",
                        "why": f"Exposure marker was observed: {value}.",
                    }
                )
            elif obs_type == "api_finding" and any(token in value.lower() for token in ("graphql", "schema", "json_response")):
                signals.append(
                    {
                        "class": "InfoLeak",
                        "confidence": max(confidence, 0.45),
                        "summary": f"API exposure candidate: {value}",
                        "why": "API or GraphQL behavior may expose schema, data, or unintended unauthenticated surface.",
                    }
                )

        if "reflection" in obs_types:
            reflected = ", ".join(SAGECoreOrchestrator._obs_values(observations, "reflection")[:3])
            signals.append(
                {
                    "class": "XSS",
                    "confidence": 0.62,
                    "summary": f"reflected input observed: {reflected or 'unknown'}",
                    "why": "Request-controlled input was reflected in the response; output escaping still needs validation.",
                    "missing": ["context-aware escaping check", "harmless script-breaking marker diff"],
                }
            )

        if "form" in obs_types and "parameter" in obs_types and any(
            token in obs_text for token in ("search", "query", "q", "redirect", "next", "url")
        ):
            signals.append(
                {
                    "class": "XSS" if any(token in obs_text for token in ("search", "query", "q")) else "SSRF",
                    "confidence": 0.42,
                    "summary": "form parameter reaches interesting input surface",
                    "why": "A form exposes parameters commonly associated with injection or redirect/URL handling.",
                }
            )

        if any(token in obs_text or token in stdout_lower for token in ("command_execution_output", "uid=", "gid=", "shell_command_execution")):
            signals.append(
                {
                    "class": "RCE",
                    "confidence": 0.9,
                    "summary": "command execution output marker observed",
                    "why": "Response contains command-output-like markers such as uid/gid or shell execution capability.",
                    "missing": ["single harmless command marker reproduction", "baseline/test diff"],
                }
            )

        if any(token in obs_text or token in stdout_lower for token in ("file_read_output", "root:x:0:0", "/bin/bash")):
            signals.append(
                {
                    "class": "LFI",
                    "confidence": 0.88,
                    "summary": "file read output marker observed",
                    "why": "Response contains file-content-like markers consistent with arbitrary file read.",
                    "missing": ["non-sensitive harmless file read proof", "path traversal normalization analysis"],
                }
            )

        route = SAGECoreOrchestrator._request_surface(step, "")[0] or ""
        route_lower = route.lower()
        if any(token in route_lower for token in ("/user/", "/users/", "/account/", "/order/", "/invoice/")) or re.search(r"/\d+(?:[/?#]|$)", route_lower):
            signals.append(
                {
                    "class": "IDOR",
                    "confidence": 0.38,
                    "summary": "object identifier surface observed",
                    "why": "Route contains user or object identifiers; authorization behavior needs validation.",
                    "missing": ["second-user authorization check", "same-role cross-object baseline/test"],
                }
            )

        if str(step.get("tool", "")) in {"repo_index", "symbol_search"}:
            risky_values = [
                str(obs.get("value", ""))
                for obs in observations
                if str(obs.get("type", "")) in {"risky_symbol", "code_snippet", "symbol_match"}
            ]
            risky_text = " ".join(risky_values).lower()
            repo_map = [
                (("exec", "system", "subprocess", "command", "shell"), "RCE"),
                (("sql", "query"), "SQLi"),
                (("auth", "role", "permission", "admin"), "AuthZ"),
                (("secret", "token", "password", "jwt", "session"), "InfoLeak"),
                (("open", "read", "file", "path"), "LFI"),
            ]
            for tokens, vuln_class in repo_map:
                if any(token in risky_text for token in tokens):
                    signals.append(
                        {
                            "class": vuln_class,
                            "confidence": 0.5,
                            "summary": f"repo risky symbol suggests {vuln_class}",
                            "why": "Repository symbol search found security-sensitive code paths that need validation.",
                            "missing": ["source-to-sink proof", "runtime reproduction"],
                        }
                    )
                    break

        deduped: list[dict] = []
        seen: set[tuple[str, str]] = set()
        for signal in signals:
            key = (str(signal.get("class")), str(signal.get("summary")))
            if key in seen:
                continue
            seen.add(key)
            deduped.append(signal)
        return deduped

    def _extract_handoff_candidates(self, target: str, store: HandoffStore) -> list[FindingCandidate]:
        candidates: list[FindingCandidate] = []
        base_id = self._next_handoff_id(store)
        seen: set[tuple[str, str, str | None]] = set()
        for item in self.evidence.to_list():
            observations = item.get("observations", []) or []
            step = item.get("step", {}) or {}
            stdout = str(item.get("stdout", "") or "")
            route, method, parameter = self._request_surface(step, target)
            evidence_id = str(item.get("evidence_id", "unknown"))
            for signal in self._candidate_signal_from_observations(step=step, observations=observations, stdout=stdout):
                vuln_class = str(signal.get("class", "Other"))
                key = (vuln_class, str(route), parameter)
                if key in seen:
                    continue
                seen.add(key)
                confidence = float(signal.get("confidence", 0.5) or 0.5)
                finding_id = self._handoff_id_at(base_id, len(candidates))
                missing = list(signal.get("missing", [])) or ["baseline request/response", "safe test request/response", "response diff"]
                candidates.append(
                    FindingCandidate(
                        id=finding_id,
                        target_type=self._handoff_target_type(target),
                        target=target,
                        scope_status="in_scope",
                        confidence=confidence,
                        risk_guess=self._risk_from_confidence(confidence),
                        vuln_class=vuln_class,
                        affected_surface=AffectedSurface(
                            route=route,
                            method=method,
                            parameter=parameter or "unknown",
                            auth_required="unknown",
                            trigger_condition=str(signal.get("summary", "unknown")),
                        ),
                        data_flow=DataFlow(
                            source=FlowEndpoint(type="request_or_tool_output", location=str(step.get("tool", "unknown"))),
                            sanitizer=FlowSanitizer(present="unknown", name=None, sufficient="unknown"),
                            sink=FlowEndpoint(type=vuln_class, location=str(signal.get("summary", "unknown"))),
                        ),
                        security_controls=SecurityControls(),
                        evidence=[
                            EvidenceRef(
                                id=evidence_id,
                                type="tool_output",
                                summary=str(signal.get("summary", "unknown")),
                                path=None,
                                line_start=None,
                                line_end=None,
                            )
                        ],
                        why_vulnerable=str(signal.get("why", "Observation suggests a vulnerability candidate; validation must confirm exploitability.")),
                        why_false_positive="Tool output or response marker may be a weak signal without a safe reproduction.",
                        missing_evidence=missing,
                        validation_questions=[
                            "Does the evidence support exploitability, or only a suspicious signal?",
                            "What exact conditions are required for a harmless PoC?",
                        ],
                        recommended_next_checks=[
                            "Collect baseline/test/diff evidence with a harmless marker.",
                            "Verify scope and safety constraints before any PoC.",
                        ],
                        do_not_do=[
                            "Do not extract credentials or secrets.",
                            "Do not use destructive payloads.",
                            "Do not perform mass scanning.",
                        ],
                    )
                )
        return candidates

    @staticmethod
    def _validation_decision_from_verification(candidate: FindingCandidate, verification: dict) -> ValidationDecision:
        score = int(verification.get("final_score", 0) or 0)
        verdict = str(verification.get("verdict", "") or "").lower()
        if verdict == "pass" and score >= 85:
            decision = "confirmed"
        elif verdict == "pass" and score >= 70:
            decision = "likely"
        elif verdict == "fail":
            decision = "inconclusive"
        else:
            decision = "inconclusive"
        poc_allowed = decision in {"confirmed", "likely"}
        return ValidationDecision(
            id=f"{candidate.id}-VALIDATION",
            input_finding_id=candidate.id,
            decision=decision,
            confidence=max(0.0, min(score / 100.0, 1.0)),
            risk=candidate.risk_guess,
            poc_allowed=poc_allowed,
            requires_human_approval=not poc_allowed,
            reasoning_summary=str(verification.get("reason", "") or "Verifier output was converted into a handoff decision."),
            exploitability_conditions=ExploitabilityConditions(
                required_authentication="unknown",
                required_role="unknown",
                required_configuration="unknown",
                required_user_interaction="unknown",
                required_environment="authorized test environment",
                required_version="unknown",
                browser_or_client_condition="unknown",
                network_condition="target must remain in scope",
            ),
            non_exploitability_conditions=[str(item) for item in verification.get("risks", []) or []],
            missing_evidence=[str(item) for item in verification.get("next_actions", []) or []],
            recommended_poc_plan=RecommendedPocPlan(
                safe_poc_goal="Use a harmless marker to compare baseline and test behavior.",
                minimal_test_steps=["Capture baseline", "Send one marker-based test", "Capture diff"],
                suggested_payload_class=["harmless_marker"],
            ),
            safety_constraints=SafetyConstraints(
                max_request_count=3,
                rate_limit="manual single-request pace",
                allowed_methods=["GET", "POST"],
                disallowed_methods=["DELETE", "PUT", "PATCH"],
                data_access_limit="Do not extract credentials, secrets, personal data, or bulk records.",
                stop_conditions=[
                    "Stop on sensitive information exposure.",
                    "Stop on repeated unexpected 5xx responses.",
                    "No destructive payloads.",
                    "No credential extraction.",
                    "No persistence.",
                    "No mass scanning.",
                ],
            ),
            expected_evidence_from_poc=[
                "baseline_request",
                "baseline_response_summary",
                "test_request",
                "test_response_summary",
                "diff",
                "status_code",
                "headers",
                "body_marker_location",
                "auth_context",
                "timestamp",
                "tool_output",
            ],
            final_recommendation=FinalRecommendation(
                poc_priority="medium" if poc_allowed else "low",
                proceed=poc_allowed,
                human_review_needed=not poc_allowed,
                notes="Converted from SAGE verification output.",
            ),
        )

    @staticmethod
    def _poc_plan_from_decision(candidate: FindingCandidate, decision: ValidationDecision) -> PocPlan:
        marker = f"SAGE_MARKER_{candidate.id}_SAFE"
        target = candidate.target
        separator = "&" if "?" in target else "?"
        return PocPlan(
            id=f"{candidate.id}-POC-PLAN",
            finding_id=candidate.id,
            based_on_validation=decision.id,
            scope_status=candidate.scope_status,
            approval_status="approved",
            risk=decision.risk,
            objective=decision.recommended_poc_plan.safe_poc_goal,
            preconditions=PocPreconditions(
                target=target,
                environment="authorized test environment",
                auth_context="unknown",
                test_account=None,
                required_role=None,
                version=None,
                feature_flag_or_config=None,
            ),
            baseline_request=f"GET {target} HTTP/1.1",
            expected_baseline="Response should not contain the harmless marker.",
            test_request=f"GET {target}{separator}sage_marker={marker} HTTP/1.1",
            marker=marker,
            evidence_to_collect=decision.expected_evidence_from_poc,
            safety_guardrails=decision.safety_constraints.stop_conditions,
            success_criteria=["Marker behavior differs in a way that supports the validated finding."],
            failure_criteria=["No marker reflection or security-relevant behavior change is observed."],
        )

    @staticmethod
    def _poc_result_from_existing_evidence(candidate: FindingCandidate, plan: PocPlan, evidence: EvidenceStore) -> PocResult:
        evidence_refs = [str(item.get("evidence_id")) for item in evidence.to_list() if item.get("evidence_id")]
        return PocResult(
            id=f"{candidate.id}-POC-RESULT",
            finding_id=candidate.id,
            result="inconclusive",
            confidence=0.0,
            risk=plan.risk,
            result_summary="No separate PoC runner was executed by the handoff MVP; plan and existing evidence were preserved.",
            test_context=TestContext(
                target=candidate.target,
                environment="authorized test environment",
                timestamp=utc_now_iso(),
                auth_context="unknown",
                test_account_role=None,
                version=None,
                tool_used="handoff_mvp",
            ),
            baseline_observation=BaselineObservation(request=plan.baseline_request, response_summary="not executed"),
            test_observation=TestObservation(request=plan.test_request, response_summary="not executed", marker_location=None),
            diff="not executed",
            evidence_refs=evidence_refs,
            impact_analysis=ImpactAnalysis(),
            limitations=["PoC execution was not automated in this safe handoff MVP path."],
            recommended_fix=["Validate input handling and output encoding for the affected surface."],
            next_steps=["Run an approved harmless marker PoC if policy permits."],
        )

    @staticmethod
    def _url_from_get_request(request_text: str, fallback: str) -> str:
        parts = str(request_text or "").strip().split()
        if len(parts) >= 2 and parts[0].upper() == "GET":
            return parts[1]
        return fallback

    @staticmethod
    def _write_poc_evidence_files(store: HandoffStore, finding_id: str, files: dict[str, str]) -> list[str]:
        evidence_dir = store.get_finding_dir(finding_id) / "evidence"
        refs: list[str] = []
        for name, content in files.items():
            path = evidence_dir / name
            write_text(str(path), content)
            refs.append(str(path))
        return refs

    def _execute_handoff_poc(
        self,
        candidate: FindingCandidate,
        plan: PocPlan,
        store: HandoffStore,
        wargame_mode: bool,
    ) -> PocResult:
        baseline_url = self._url_from_get_request(plan.baseline_request, candidate.target)
        test_url = self._url_from_get_request(plan.test_request, candidate.target)
        manifest = load_tools_manifest()
        baseline_step = {
            "tool": "http_request",
            "target": candidate.target,
            "params": {"method": "GET", "url": baseline_url},
            "time_based": True,
        }
        test_step = {
            "tool": "http_request",
            "target": candidate.target,
            "params": {"method": "GET", "url": test_url},
            "time_based": True,
        }
        baseline = self.runtime.execute(baseline_step, manifest)
        test = self.runtime.execute(test_step, manifest)
        baseline_stdout = str(baseline.get("stdout", "") or "")
        test_stdout = str(test.get("stdout", "") or "")
        diff = "\n".join(
            difflib.unified_diff(
                baseline_stdout.splitlines(),
                test_stdout.splitlines(),
                fromfile="baseline",
                tofile="test",
                lineterm="",
            )
        )
        marker_seen = plan.marker in test_stdout
        flag_seen = "flag{" in test_stdout.lower()
        if marker_seen or (wargame_mode and flag_seen):
            result_status = "confirmed"
            confidence = max(candidate.confidence, 0.8)
        elif int(test.get("exit_code", 1) or 1) != 0:
            result_status = "blocked"
            confidence = 0.0
        else:
            result_status = "not_reproduced"
            confidence = 0.3
        evidence_refs = self._write_poc_evidence_files(
            store=store,
            finding_id=candidate.id,
            files={
                "request_baseline.http": plan.baseline_request,
                "response_baseline.txt": baseline_stdout,
                "request_test.http": plan.test_request,
                "response_test.txt": test_stdout,
                "diff.txt": diff,
            },
        )
        return PocResult(
            id=f"{candidate.id}-POC-RESULT",
            finding_id=candidate.id,
            result=result_status,
            confidence=confidence,
            risk=plan.risk,
            result_summary=(
                "Wargame flag or marker was observed in scoped PoC output."
                if result_status == "confirmed"
                else "Scoped PoC request completed without confirming the expected marker or flag."
            ),
            test_context=TestContext(
                target=candidate.target,
                environment="authorized wargame environment" if wargame_mode else "authorized test environment",
                timestamp=utc_now_iso(),
                auth_context="unknown",
                test_account_role=None,
                version=None,
                tool_used="http_request",
            ),
            baseline_observation=BaselineObservation(
                request=plan.baseline_request,
                response_summary=baseline_stdout[:1000] or "empty response",
            ),
            test_observation=TestObservation(
                request=plan.test_request,
                response_summary=test_stdout[:1000] or "empty response",
                marker_location="body" if marker_seen or flag_seen else None,
            ),
            diff=diff or "no response diff",
            evidence_refs=evidence_refs,
            impact_analysis=ImpactAnalysis(
                confidentiality="flag capture" if flag_seen else "unknown",
                integrity="unknown",
                availability="unknown",
                required_privilege="unknown",
                user_interaction="none",
                attack_complexity="low" if result_status == "confirmed" else "unknown",
            ),
            limitations=[] if result_status == "confirmed" else ["Generic HTTP marker PoC may not match the validated exploit path."],
            recommended_fix=["Fix the validated root cause and add regression coverage."],
            next_steps=["Preserve baseline/test/diff evidence for report review."],
        )

    def _write_handoff_artifacts(
        self,
        target: str,
        verification: dict,
        handoff_dir: str | Path,
        no_auto_poc: bool,
        wargame_mode: bool = False,
    ) -> list[dict]:
        store = HandoffStore(root=Path(handoff_dir))
        validator = HandoffValidator()
        saved: list[dict] = []
        for candidate in self._extract_handoff_candidates(target=target, store=store):
            candidate_check = validator.check_candidate_for_validation(candidate)
            if candidate_check.status == ValidationStatus.INVALID:
                saved.append({"id": candidate.id, "status": candidate_check.status.value, "reason": candidate_check.reason})
                continue
            candidate_path = store.save_candidate(candidate)
            decision = self._validation_decision_from_verification(candidate, verification)
            validation_path = store.save_validation(decision)
            gate = validator.check_poc_allowed(candidate, decision, wargame_mode=wargame_mode)
            item = {
                "id": candidate.id,
                "candidate": str(candidate_path),
                "validation": str(validation_path),
                "poc_gate": gate.status.value,
                "poc_gate_reason": gate.reason,
                "warnings": gate.warnings,
            }
            if gate.allowed:
                plan = self._poc_plan_from_decision(candidate, decision)
                item["poc_plan"] = str(store.save_poc_plan(plan))
                if not no_auto_poc:
                    result = self._execute_handoff_poc(candidate, plan, store, wargame_mode=wargame_mode)
                    item["poc_result"] = str(store.save_poc_result(result))
            saved.append(item)
        return saved

    def _verification_feedback_steps(
        self,
        target: str,
        verification: dict,
        completed_tools: set[str],
        pending_tools: set[str],
        scan_mode: str,
        force: bool,
        operator_instruction: str = "",
    ) -> list[dict]:
        if not self._verification_llm_configured():
            return []
        handoff = self._verification_handoff_payload(verification)
        instruction = (
            self._verification_followup_instruction(verification)
            + "\n\nVERIFICATION_HANDOFF_JSON:\n"
            + json.dumps(handoff, ensure_ascii=True)
        )
        if str(operator_instruction or "").strip():
            instruction += "\n\nLive operator update:\n" + str(operator_instruction).strip()
        pseudo_step = {"tool": "verification_feedback", "target": target, "params": {}}
        pseudo_result = {
            "exit_code": 0,
            "stdout": json.dumps(
                {
                    "verdict": verification.get("verdict"),
                    "score": verification.get("final_score"),
                    "reason": verification.get("reason", ""),
                    "next_actions": verification.get("next_actions", []),
                    "handoff": handoff,
                },
                ensure_ascii=True,
            ),
            "stderr": "",
        }
        return self.planner.self_correct(
            step=pseudo_step,
            result=pseudo_result,
            observations=[],
            profile=self.profile,
            completed_tools=completed_tools,
            pending_tools=pending_tools,
            scan_mode=scan_mode,
            instruction=instruction,
            force=force,
        )

    @staticmethod
    def _should_continue_from_verification(verification: dict, loop_index: int) -> bool:
        if loop_index >= SAGECoreOrchestrator._verification_driven_max_loops():
            return False
        if str(verification.get("verdict", "")).strip().lower() == "pass":
            return False
        next_actions = verification.get("next_actions", []) or []
        return any(str(item).strip() for item in next_actions)

    @staticmethod
    def _summarize_run_logs(run_logs: list[dict]) -> str:
        total = len(run_logs)
        failures = sum(1 for item in run_logs if int(item.get("exit_code", 0)) != 0)
        by_tool: dict[str, dict[str, int]] = {}
        for item in run_logs:
            tool = item.get("tool", "unknown")
            stat = by_tool.setdefault(tool, {"runs": 0, "failures": 0})
            stat["runs"] += 1
            if int(item.get("exit_code", 0)) != 0:
                stat["failures"] += 1
        lines = [
            "# RunLog Summary",
            f"- total_steps: {total}",
            f"- failed_steps: {failures}",
            "",
            "## Per Tool",
        ]
        for tool, stat in sorted(by_tool.items()):
            lines.append(f"- {tool}: runs={stat['runs']} failures={stat['failures']}")
        return "\n".join(lines)

    def _load_resume_state(self, snapshot_path: Path) -> tuple[deque, list[dict]]:
        data = json.loads(read_text(str(snapshot_path)))
        self.kg.nodes = data.get("kg", {}).get("nodes", {})
        self.kg.edges = data.get("kg", {}).get("edges", [])
        self.evidence.items = data.get("evidence", [])
        self.evidence.claims = data.get("claims", [])
        self.planner._retry_count = data.get("planner_retry_count", {})
        self.scheduler.tool_health = data.get("tool_health", {})
        remaining = data.get("remaining_plan", [])
        run_logs = data.get("run_logs", [])
        return deque(remaining), run_logs

    def _write_snapshot(
        self,
        snapshot_path: Path,
        remaining_plan: deque,
        run_logs: list[dict],
        status: str,
    ) -> None:
        payload = {
            "status": status,
            "remaining_plan": list(remaining_plan),
            "run_logs": run_logs,
            "kg": self.kg.to_dict(),
            "evidence": self.evidence.to_list(),
            "claims": self.evidence.claims_list(),
            "planner_retry_count": self.planner._retry_count,
            "tool_health": self.scheduler.tool_health,
        }
        write_text(str(snapshot_path), json.dumps(payload, ensure_ascii=True))

    def _build_candidates_report_and_verify(
        self,
        target: str,
        budget: CandidateCRSBudget,
        out_dir: Path,
    ) -> tuple[CandidateQueue, str, dict]:
        """Build the candidate queue, write candidate/offline artifacts, and run verification.

        Shared by the mid-loop verification checkpoint and the final finalize pass so both
        paths stay identical. Returns the candidate queue, the markdown report body, and the
        verification result.
        """
        candidate_queue = CandidateQueue.from_evidence(
            target=target,
            evidence=self.evidence,
            limit=budget.max_candidates,
        )
        report_md = build_markdown_report(
            target=target,
            kg=self.kg,
            evidence=self.evidence,
            candidates=candidate_queue.to_dict().get("candidates", []),
        )
        write_text(
            str(out_dir / "candidates.json"),
            json.dumps(
                {
                    "mode": "candidate_driven_crs",
                    "budget": budget.to_dict(),
                    **candidate_queue.to_dict(),
                },
                ensure_ascii=True,
            ),
        )
        offline_focus = build_offline_focus_bundle(target=target, evidence=self.evidence)
        write_text(str(out_dir / "offline_focus.json"), json.dumps(offline_focus, ensure_ascii=True))
        write_candidate_files(offline_focus, out_dir)
        verification = VerificationJudge().evaluate(
            target=target,
            profile=self.profile,
            report_md=report_md,
            evidence=self.evidence,
            kg=self.kg,
        )
        return candidate_queue, report_md, verification

    def _bootstrap_or_resume_plan(
        self,
        *,
        target: str,
        cfg: RunConfig,
        snapshot_path: Path,
    ) -> tuple[deque, list[dict]]:
        """Load a resumable plan from a snapshot, or bootstrap a fresh plan from the scenario."""
        log = get_logger(__name__)
        if cfg.resume and snapshot_path.exists():
            plan, run_logs = self._load_resume_state(snapshot_path=snapshot_path)
            log.info("session_resumed", extra={"remaining_steps": len(plan)})
            return plan, run_logs
        planned = self.planner.bootstrap_plan(
            target=target,
            scenario=cfg.scenario,
            scan_mode=cfg.scan_mode,
            instruction=cfg.instruction,
            profile=self.profile,
            force=cfg.force,
            kg=self.kg,
        )
        planned = self.scheduler.schedule(planned, profile=self.profile)
        return deque(planned), []

    def _finalize_run(
        self,
        *,
        target: str,
        cfg: RunConfig,
        project_root: Path,
        target_root: Path,
        out_dir: Path,
        snapshot_path: Path,
        run_logs: list[dict],
        candidate_queue: CandidateQueue,
        report_md: str,
        final_verification: dict,
    ) -> dict:
        """Write the final report/runlog/snapshot artifacts, optional handoff packets, and
        return the run result dictionary."""
        log = get_logger(__name__)
        report_html = build_html_report(
            target=target,
            kg=self.kg,
            evidence=self.evidence,
            candidates=candidate_queue.to_dict().get("candidates", []),
        )
        candidates_path = out_dir / "candidates.json"
        offline_focus_path = out_dir / "offline_focus.json"
        handoff_artifacts = (
            self._write_handoff_artifacts(
                target=target,
                verification=final_verification,
                handoff_dir=cfg.handoff_dir,
                no_auto_poc=cfg.no_auto_poc,
                wargame_mode=cfg.wargame_mode,
            )
            if cfg.handoff_enabled
            else []
        )
        md_path = out_dir / "report.md"
        html_path = out_dir / "report.html"
        runlog_path = out_dir / "runlog.json"
        runlog_summary_path = out_dir / "runlog.summary.md"
        write_text(str(md_path), report_md)
        write_text(str(html_path), report_html)
        write_text(str(runlog_path), json.dumps(run_logs, ensure_ascii=True))
        write_text(str(runlog_summary_path), self._summarize_run_logs(run_logs))
        self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=deque(), run_logs=run_logs, status="completed")
        self._sync_latest_dir(
            target_root=target_root,
            out_dir=out_dir,
            file_names=["report.md", "report.html", "runlog.json", "runlog.summary.md", "snapshot.json", "candidates.json", "offline_focus.json", "findings"],
        )
        log.info("report_ready", extra={"markdown": str(md_path), "html": str(html_path), "bytes": len(report_md)})
        return {
            "target": target,
            "report_md": report_md,
            "report_html": report_html,
            "report_md_path": str(md_path),
            "report_html_path": str(html_path),
            "runlog_path": str(runlog_path),
            "runlog_summary_path": str(runlog_summary_path),
            "snapshot_path": str(snapshot_path),
            "candidates_path": str(candidates_path),
            "offline_focus_path": str(offline_focus_path),
            "candidate_count": len(candidate_queue.candidates),
            "project_root": str(project_root),
            "output_dir": str(out_dir),
            "target_root": str(target_root),
            "verification": final_verification,
            "handoff_artifacts": handoff_artifacts,
        }

    def run(
        self,
        target: str,
        force: bool = False,
        resume: bool = False,
        scenario: str = "default",
        scope_allowlist: list[str] | None = None,
        scan_mode: str = "balanced",
        instruction: str = "",
        handoff_enabled: bool = False,
        handoff_dir: str | Path = Path("artifacts") / "handoff",
        no_auto_poc: bool = False,
        wargame_mode: bool = False,
        max_candidates: int | None = None,
        llm_budget_usd: float | None = None,
        identities: list[dict] | None = None,
        dynamic_instruction_provider: Callable[[], str] | None = None,
    ) -> dict:
        cfg = RunConfig(
            force=force,
            resume=resume,
            scenario=scenario,
            scope_allowlist=list(scope_allowlist or []),
            scan_mode=scan_mode,
            instruction=instruction,
            handoff_enabled=handoff_enabled,
            handoff_dir=handoff_dir,
            no_auto_poc=no_auto_poc,
            wargame_mode=wargame_mode,
            max_candidates=max_candidates,
            llm_budget_usd=llm_budget_usd,
            identities=list(identities or []),
            dynamic_instruction_provider=dynamic_instruction_provider,
        )
        self._configure_identities(cfg.identities)
        self._configure_browser()
        log = get_logger(__name__)
        manifest = load_tools_manifest()
        session = {"target": target, "profile": self.profile}
        log.info("session_start", extra=session)
        budget = CandidateCRSBudget.from_env(max_candidates=max_candidates, llm_budget_usd=llm_budget_usd)
        if hasattr(self.planner, "max_llm_steps"):
            self.planner.max_llm_steps = min(int(getattr(self.planner, "max_llm_steps", budget.max_llm_calls)), budget.max_llm_calls)
            if budget.max_llm_calls <= 0:
                self.planner._llm_usable = False
                self.planner._secondary_llm_usable = False

        def _effective_instruction() -> str:
            base = str(instruction or "").strip()
            if dynamic_instruction_provider is None:
                return base
            try:
                live = str(dynamic_instruction_provider() or "").strip()
            except Exception:
                return base
            if not live or live == base:
                return base
            if not base:
                return live
            return f"{base}\n\nLive operator update:\n{live}"

        configured_scope = manifest.get("settings", {}).get("safety", {}).get("allowlist", [])
        final_scope = list(configured_scope) + list(scope_allowlist or [])
        self._enforce_risky_scope_requirement(
            target=target,
            final_scope=final_scope,
            cfg=cfg,
        )
        if not self.scope_guard.allow(target=target, allowlist=final_scope):
            raise RuntimeError(f"target out of scope: {target}")

        project_root = Path(__file__).resolve().parents[1]
        target_root = self._target_root_dir(project_root=project_root, target=target)
        target_root.mkdir(parents=True, exist_ok=True)
        out_dir = self._latest_run_dir(target_root) if resume else None
        if out_dir is None:
            out_dir = self._next_run_dir(target_root)
            out_dir.mkdir(parents=True, exist_ok=True)
        snapshot_path = out_dir / "snapshot.json"

        plan, run_logs = self._bootstrap_or_resume_plan(
            target=target,
            cfg=cfg,
            snapshot_path=snapshot_path,
        )

        state = ExecState(
            plan=plan,
            run_logs=run_logs,
            completed_tools={str(item.get("tool", "")) for item in run_logs if item.get("tool")},
            pending_tools={str(item.get("tool", "")) for item in plan if item.get("tool")},
            completed_step_signatures={
                self._step_signature(item)
                for item in run_logs
                if item.get("tool") and item.get("target") is not None
            },
            pending_step_signatures={
                self._step_signature(item) for item in plan if item.get("tool")
            },
        )

        self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=state.plan, run_logs=state.run_logs, status="running")
        self._sync_latest_dir(target_root=target_root, out_dir=out_dir, file_names=["snapshot.json"])

        max_concurrency = manifest.get("settings", {}).get("safety", {}).get("max_concurrency", 3)
        verification_loop = 0
        executor = PlanExecutor(
            kg=self.kg,
            evidence=self.evidence,
            policy=self.policy,
            scheduler=self.scheduler,
            planner=self.planner,
            runtime=self.runtime,
            profile=self.profile,
            step_signature=self._step_signature,
            is_multi_instance_tool=self._is_multi_instance_tool,
            build_claims=self._build_claims,
            write_snapshot=self._write_snapshot,
            sync_latest_dir=self._sync_latest_dir,
            summarize_run_logs=self._summarize_run_logs,
        )

        signal_pack_names = signal_packs.packs_for(profile=self.profile, wargame=cfg.wargame_mode)
        oob_listener, oob_base_url = self._start_oob_listener()
        while True:
            executor.drain(
                state=state,
                cfg=cfg,
                manifest=manifest,
                max_concurrency=max_concurrency,
                final_scope=final_scope,
                signal_pack_names=signal_pack_names,
                out_dir=out_dir,
                target_root=target_root,
                snapshot_path=snapshot_path,
                effective_instruction=_effective_instruction,
                oob_base_url=oob_base_url,
            )

            _, _, verification = self._build_candidates_report_and_verify(
                target=target,
                budget=budget,
                out_dir=out_dir,
            )
            if not self._should_continue_from_verification(verification, verification_loop):
                break
            verification_loop += 1
            followup_steps = self._verification_feedback_steps(
                target=target,
                verification=verification,
                completed_tools=state.completed_tools | state.completed_step_signatures,
                pending_tools=state.pending_tools | state.pending_step_signatures,
                scan_mode=cfg.scan_mode,
                force=cfg.force,
                operator_instruction=_effective_instruction(),
            )
            followup_steps = self.scheduler.schedule(followup_steps, profile=self.profile)
            appended = 0
            for next_step in followup_steps:
                next_tool = str(next_step.get("tool", ""))
                if not next_tool:
                    continue
                next_signature = self._step_signature(next_step)
                if self._is_multi_instance_tool(next_tool):
                    if next_signature in state.completed_step_signatures or next_signature in state.pending_step_signatures:
                        continue
                else:
                    if next_tool in state.completed_tools or next_tool in state.pending_tools:
                        continue
                next_step.setdefault("planner_source", "verification_feedback")
                next_step.setdefault(
                    "planner_rationale",
                    self._verification_followup_instruction(verification),
                )
                state.plan.append(next_step)
                state.pending_tools.add(next_tool)
                state.pending_step_signatures.add(next_signature)
                appended += 1
            if appended == 0:
                break
            self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=state.plan, run_logs=state.run_logs, status="running")
            self._sync_latest_dir(
                target_root=target_root,
                out_dir=out_dir,
                file_names=["snapshot.json", "runlog.json", "runlog.summary.md"],
            )

        if oob_listener is not None:
            self._correlate_oob(listener=oob_listener, target=target)
            oob_listener.stop()

        candidate_queue, report_md, final_verification = self._build_candidates_report_and_verify(
            target=target,
            budget=budget,
            out_dir=out_dir,
        )
        return self._finalize_run(
            target=target,
            cfg=cfg,
            project_root=project_root,
            target_root=target_root,
            out_dir=out_dir,
            snapshot_path=snapshot_path,
            run_logs=run_logs,
            candidate_queue=candidate_queue,
            report_md=report_md,
            final_verification=final_verification,
        )
