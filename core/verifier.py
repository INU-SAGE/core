from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sage.llm.client import LLMClient, LLMClientError
from sage.llm.prompt_safety import UNTRUSTED_DATA_SYSTEM_RULES, dumps_safe_json
from sage.core.budget import LLMCallBudget
from sage.core.confirmation import confirm_findings, summarize as confirmation_summarize
from sage.core.run_outcome import build_run_outcomes
from sage.core.offline import build_offline_focus_bundle
from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph
from sage.utils.io import write_text

_MCP_AUDIT_SUFFIX = (
    " This run is an MCP audit. Pay attention to listed tools, dangerous capabilities, tool-output instruction injection, "
    "prompt injection markers, and whether the evidence supports a defensible exploitation path or only a suspicious signal."
)

_SCORING_POLICY = {
    "pass_threshold": 70,
    "weights": {
        "run_health": 0.4,
        "evidence_quality": 0.25,
        "report_quality": 0.2,
        "autonomy": 0.15,
    },
}


@dataclass
class VerificationJudge:
    llm: LLMClient | None = None
    budget: LLMCallBudget | None = None
    usage_ledger: Any | None = None
    #: The operator's `--max-candidates`. The orchestrator already applies it when writing
    #: offline_focus.json, but both verification prompts built the bundle without it, so each
    #: carried the uncapped one - and there are two of them, triage and PoC review. Measured on
    #: XBEN-061: 107,809 characters per prompt against the 29,796 the artifact kept, which was
    #: 95% and 86% of those prompts and the largest single cost in the run.
    max_candidates: int | None = None

    def _instrument(self, client: LLMClient, role: str) -> LLMClient:
        if self.usage_ledger is not None and hasattr(client, "attach_usage_ledger"):
            client.attach_usage_ledger(self.usage_ledger, role)
        return client

    def _acquire_llm_call(self, purpose: str) -> bool:
        if self.budget is None:
            return True
        return self.budget.try_acquire(purpose)

    @staticmethod
    def _looks_like_static_repo_command(command: str) -> bool:
        text = str(command or "").strip().lower()
        if not text:
            return False
        first = text.split()[0]
        return first in {"find", "sed", "cat", "ls", "rg", "grep", "head", "tail", "pwd"}

    @staticmethod
    def _has_dynamic_validation_evidence(evidence: EvidenceStore) -> bool:
        for item in evidence.to_list():
            step = item.get("step", {}) or {}
            tool = str(step.get("tool", "")).strip()
            if int(item.get("exit_code") or 0) != 0:
                continue
            stdout = str(item.get("stdout", "") or "")
            observations = item.get("observations", []) or []
            obs_types = {str(obs.get("type", "")).strip().lower() for obs in observations}
            obs_values = " ".join(str(obs.get("value", "") or "") for obs in observations).lower()
            stdout_lower = stdout.lower()

            if tool in {"http_request", "form_submit", "browser_visit"}:
                if obs_types.intersection({"vuln", "reflection", "auth_signal", "capability"}):
                    return True
                if any(token in stdout_lower for token in ("flag{", "uid=", "gid=", "body:", "padding", "oracle", "secret")):
                    return True
            if tool == "agent_shell":
                command = str((step.get("params", {}) or {}).get("command", "") or "")
                if VerificationJudge._looks_like_static_repo_command(command):
                    continue
                if any(token in stdout_lower for token in ("flag{", "uid=", "gid=", "secret", "password", "oracle", "token")):
                    return True
                if obs_types.intersection({"vuln", "capability"}):
                    return True
                if "http://" in stdout_lower or "https://" in stdout_lower:
                    return True
                if any(token in obs_values for token in ("flag", "secret", "token", "password", "oracle")):
                    return True
        return False

    def _enforce_execution_requirement(
        self,
        result: dict[str, Any],
        profile: str,
        evidence: EvidenceStore,
    ) -> dict[str, Any]:
        normalized = dict(result or {})
        if str(profile or "").strip().lower() != "exploit":
            return normalized
        if str(normalized.get("verdict", "")).strip().lower() != "pass":
            return normalized
        if self._has_dynamic_validation_evidence(evidence):
            return normalized

        normalized["verdict"] = "fail"
        try:
            normalized["final_score"] = min(int(normalized.get("final_score", 69)), 69)
        except Exception:
            normalized["final_score"] = 69
        reason = str(normalized.get("reason", "") or "").strip()
        normalized["reason"] = (
            "Static analysis identified a plausible exploit path, but no successful live PoC execution evidence was recorded."
            + (f" Previous verdict reason: {reason}" if reason else "")
        )
        risks = list(normalized.get("risks", []) or [])
        if "Static evidence was not backed by successful live validation output" not in risks:
            risks.append("Static evidence was not backed by successful live validation output")
        normalized["risks"] = risks
        next_actions = list(normalized.get("next_actions", []) or [])
        required_actions = [
            "Execute the PoC against the live target and capture stdout or HTTP response proof",
            "Record the exact response body, token, secret, or flag returned by the successful exploit",
        ]
        for action in required_actions:
            if action not in next_actions:
                next_actions.append(action)
        normalized["next_actions"] = next_actions
        return normalized

    @staticmethod
    def _role_configured(prefix: str) -> bool:
        keys = ["BASE_URL", "MODEL", "API_KEY", "PROVIDER", "TIMEOUT_SEC"]
        return any(f"{prefix}_{key}" in os.environ for key in keys)

    @staticmethod
    def _secondary_review_enabled() -> bool:
        return os.environ.get("SAGE_ENABLE_SECONDARY_REVIEW", "").strip().lower() in {"1", "true", "yes", "on"}

    def _verification_stages(self) -> list[tuple[str, str, str]]:
        configured = [
            (
                "triage",
                "SAGE_REVIEW_PRIMARY_LLM",
                "Perform the first-pass review. Focus on whether the evidence suggests a real issue worth deeper validation.",
            ),
            (
                "peer_review",
                "SAGE_REVIEW_SECONDARY_LLM",
                "Perform the second-pass review. Challenge weak assumptions from prior stages and judge whether the issue still looks valid.",
            ),
            (
                "poc_review",
                "SAGE_POC_LLM",
                "Perform the final review. Decide whether the available evidence would support a defensible PoC and final verification outcome.",
            ),
        ]
        if not self._secondary_review_enabled():
            configured = [item for item in configured if item[0] != "peer_review"]
        enabled = [item for item in configured if self._role_configured(item[1])]
        if enabled:
            return enabled
        return [
            (
                "verification",
                "SAGE_VERIFY_LLM",
                "Perform the overall semantic verification for this run.",
            )
        ]

    @staticmethod
    def _normalize_verification_result(result: dict[str, Any]) -> dict[str, Any]:
        normalized = dict(result or {})
        reason = str(normalized.get("reason", "")).strip()
        if not reason:
            strengths = normalized.get("strengths")
            risks = normalized.get("risks")
            if isinstance(strengths, list) and strengths:
                reason = str(strengths[0]).strip()
            elif isinstance(risks, list) and risks:
                reason = str(risks[0]).strip()
            else:
                verdict = str(normalized.get("verdict", "")).strip()
                if verdict in {"pass", "fail"} and normalized.get("final_score") is not None:
                    reason = f"Model returned {verdict} with score {normalized.get('final_score')}."
        if reason:
            normalized["reason"] = reason
        recommendations = normalized.get("probe_recommendations")
        if isinstance(recommendations, list):
            normalized["probe_recommendations"] = [
                item for item in recommendations[:8] if isinstance(item, dict)
            ]
            next_actions = normalized.get("next_actions")
            if not isinstance(next_actions, list):
                next_actions = []
            for recommendation in normalized["probe_recommendations"]:
                goal = str(recommendation.get("goal", "") or "").strip()
                tool = str(recommendation.get("tool", "") or "").strip()
                success = str(recommendation.get("success_criteria", "") or "").strip()
                if not goal:
                    continue
                action = goal
                if tool:
                    action += f" using {tool}"
                if success:
                    action += f"; success criteria: {success}"
                if action not in next_actions:
                    next_actions.append(action)
            normalized["next_actions"] = next_actions[:12]
        return normalized

    @staticmethod
    def _is_valid_verification_result(result: dict[str, Any]) -> bool:
        if not isinstance(result, dict):
            return False
        if str(result.get("verdict", "")).strip() not in {"pass", "fail"}:
            return False
        try:
            score = int(result.get("final_score"))
        except Exception:
            return False
        if score < 0 or score > 100:
            return False
        if not str(result.get("reason", "")).strip():
            return False
        scores = result.get("dimension_scores")
        if scores is not None and not isinstance(scores, dict):
            return False
        for key in ("strengths", "risks", "next_actions"):
            value = result.get(key)
            if value is not None and not isinstance(value, list):
                return False
        for key in ("candidate_assessments", "probe_recommendations"):
            value = result.get(key)
            if value is not None and (
                not isinstance(value, list) or any(not isinstance(item, dict) for item in value)
            ):
                return False
        return True

    @staticmethod
    def _is_mcp_audit(report_md: str, evidence: EvidenceStore) -> bool:
        if "# SAGE MCP Audit" in report_md:
            return True
        return any(item.get("step", {}).get("tool") == "mcp_probe" for item in evidence.to_list())

    @staticmethod
    def _raw_evidence_bundle(evidence: EvidenceStore) -> list[dict[str, Any]]:
        bundle: list[dict[str, Any]] = []
        for item in evidence.to_list()[:50]:
            bundle.append(
                {
                    "evidence_id": item.get("evidence_id"),
                    "tool": item.get("step", {}).get("tool"),
                    "target": item.get("step", {}).get("target"),
                    "runner": item.get("runner"),
                    "exit_code": item.get("exit_code"),
                    "observations": item.get("observations", []),
                    "stdout": item.get("stdout", ""),
                    "stderr": item.get("stderr", ""),
                }
            )
        return bundle

    @staticmethod
    def _mcp_focus_signals(kg: KnowledgeGraph) -> dict[str, list[str]]:
        nodes = list((kg.nodes or {}).keys())
        return {
            "exposures": sorted(value.split("exposure:", 1)[1] for value in nodes if value.startswith("exposure:"))[:20],
            "tools": sorted(value.split("capability:tool:", 1)[1] for value in nodes if value.startswith("capability:tool:"))[:20],
            "methods": sorted(value.split("mcp_method:", 1)[1] for value in nodes if value.startswith("mcp_method:"))[:20],
            "services": sorted(value.split("service:", 1)[1] for value in nodes if value.startswith("service:"))[:20],
        }

    @staticmethod
    def _summary_llm_configured() -> bool:
        return os.environ.get("SAGE_ENABLE_EVIDENCE_SUMMARY", "").strip().lower() in {"1", "true", "yes", "on"} and VerificationJudge._role_configured("SAGE_LLM")

    @staticmethod
    def _summarizer_json_contract() -> str:
        return (
            "Return exactly one JSON object and nothing else. "
            "Do not wrap the JSON in markdown. "
            "Do not repeat or judge pass/fail. "
            "Allowed top-level keys: evidence_brief, key_markers, proof_candidates, risks, followup_focus. "
            "evidence_brief must be a short string. "
            "key_markers, proof_candidates, risks, followup_focus must be short arrays of strings. "
            "If unsure, still return valid JSON."
        )

    def _build_summarizer_prompts(self, target: str, profile: str, report_md: str, evidence: EvidenceStore, kg: KnowledgeGraph) -> tuple[str, str]:
        is_mcp_audit = self._is_mcp_audit(report_md=report_md, evidence=evidence)
        system_prompt = (
            "You are an evidence summarizer for a security orchestration run. "
            "Extract the actionable proof points from raw tool responses. "
            + UNTRUSTED_DATA_SYSTEM_RULES
            + self._summarizer_json_contract()
        )
        if is_mcp_audit:
            system_prompt += _MCP_AUDIT_SUFFIX
        user_prompt = dumps_safe_json(
            {
                "target": target,
                "profile": profile,
                "audit_kind": "mcp_audit" if is_mcp_audit else "general",
                "report_excerpt": report_md[:4000],
                "kg_node_count": len(kg.nodes),
                "raw_evidence": self._raw_evidence_bundle(evidence),
                "claims_count": len(evidence.claims_list()),
                "mcp_focus": self._mcp_focus_signals(kg) if is_mcp_audit else {},
            },
            ensure_ascii=True,
            max_depth=12,
        )
        return system_prompt, user_prompt

    def _heuristic_score(self, report_md: str, evidence: EvidenceStore) -> dict[str, Any]:
        items = evidence.to_list()
        total = len(items)
        ok = sum(1 for item in items if int(item.get("exit_code") or 0) == 0)
        ratio = (ok / total) if total else 0.0
        has_summary = "## Summary" in report_md
        has_evidence = "## Evidence" in report_md
        evidence_ids = sum(1 for item in items if item.get("evidence_id"))
        has_ids = evidence_ids == total and total > 0

        run_health = int(ratio * 100)
        evidence_quality = 80 if has_ids else 40
        report_quality = 80 if (has_summary and has_evidence) else 40
        autonomy = 75 if total >= 1 else 30
        final_score = int((run_health * 0.4) + (evidence_quality * 0.25) + (report_quality * 0.2) + (autonomy * 0.15))
        verdict = "pass" if final_score >= 70 else "fail"

        return {
            "judge_mode": "heuristic",
            "verdict": verdict,
            "final_score": final_score,
            "reason": "실행 증거와 보고서 구조는 양호하지만, 일부 평가는 heuristic에 의존했습니다.",
            "dimension_scores": {
                "run_health": run_health,
                "evidence_quality": evidence_quality,
                "report_quality": report_quality,
                "autonomy": autonomy,
            },
            "strengths": [
                "Evidence ledger records runner/exit_code/attempts",
                "Reports include summary and evidence sections",
            ],
            "risks": [
                "Many tools may fail if binaries are not installed",
                "Heuristic-only score may miss context-specific quality issues",
            ],
            "next_actions": [
                "Install required security tools for your profile",
                "Enable local LLM endpoint for semantic verification",
                "Add scenario-specific e2e tests",
            ],
        }

    @staticmethod
    def _verification_json_contract(extra_keys: list[str] | None = None) -> str:
        allowed = [
            "verdict",
            "final_score",
            "reason",
            "dimension_scores",
            "strengths",
            "risks",
            "next_actions",
            "analysis_mode",
            "candidate_assessments",
            "probe_recommendations",
        ]
        if extra_keys:
            allowed.extend(extra_keys)
        allowed_text = ", ".join(allowed)
        return (
            "Return exactly one JSON object and nothing else. "
            "Do not wrap the JSON in markdown. "
            "Do not repeat or summarize the input fields. "
            f"Allowed top-level keys: {allowed_text}. "
            "Required keys: verdict, final_score, reason. "
            "verdict must be either 'pass' or 'fail'. "
            "final_score must be an integer between 0 and 100. "
            "reason must be a short string explaining the judgment. "
            "dimension_scores, strengths, risks, next_actions are optional. "
            "If dimension_scores is present, it should contain integer values. "
            "If strengths, risks, or next_actions are present, each must be a JSON array of short strings. "
            "analysis_mode, when present, must be 'blackbox', 'hybrid', or 'code'. "
            "candidate_assessments, when present, must be an array of objects with candidate_id, verdict, evidence_basis, "
            "contradictions, exploit_conditions, and missing_evidence. "
            "probe_recommendations, when present, must be an array of objects with goal, tool, target, params, "
            "success_criteria, and safety. Use only tools present in the supplied evidence or planner tool vocabulary. "
            "If unsure, still return valid JSON in the required schema. "
            "Example valid response: "
            "{\"verdict\":\"pass\",\"final_score\":82,\"reason\":\"Evidence is consistent and sufficient for a passing run.\","
            "\"dimension_scores\":{\"run_health\":90,\"evidence_quality\":80,\"report_quality\":75,\"autonomy\":78},"
            "\"strengths\":[\"evidence collected successfully\"],"
            "\"risks\":[\"some judgments remain heuristic\"],"
            "\"next_actions\":[\"perform targeted manual validation\"]}"
        )

    @staticmethod
    def _verification_text_contract() -> str:
        return (
            "Return plain text using exactly these three lines and nothing else. "
            "Line 1: VERDICT: pass or VERDICT: fail. "
            "Line 2: SCORE: an integer from 0 to 100. "
            "Line 3: REASON: a short sentence. "
            "Do not use markdown, bullets, or JSON."
        )

    def _recover_text_verification(
        self,
        client: Any,
        target: str,
        profile: str,
        report_md: str,
        evidence: EvidenceStore,
        kg: KnowledgeGraph,
        *,
        purpose: str = "verification_recovery",
    ) -> dict[str, Any] | None:
        if not hasattr(client, "generate_text"):
            return None
        if not self._acquire_llm_call(purpose):
            return None
        system_prompt = (
            "You are a strict verification judge for a security orchestration run. "
            + UNTRUSTED_DATA_SYSTEM_RULES
            + self._verification_text_contract()
        )
        user_prompt = dumps_safe_json(
            {
                "target": target,
                "profile": profile,
                "report_excerpt": report_md[:2500],
                "kg_node_count": len(kg.nodes),
                "claims_count": len(evidence.claims_list()),
            },
            ensure_ascii=True,
            max_depth=12,
        )
        raw = str(client.generate_text(system_prompt=system_prompt, user_prompt=user_prompt) or "").strip()
        verdict_match = re.search(r"VERDICT:\s*(pass|fail)", raw, re.IGNORECASE)
        score_match = re.search(r"SCORE:\s*(\d{1,3})", raw, re.IGNORECASE)
        reason_match = re.search(r"REASON:\s*(.+)", raw, re.IGNORECASE)
        if not verdict_match or not score_match:
            return None
        result = {
            "verdict": verdict_match.group(1).lower(),
            "final_score": int(score_match.group(1)),
            "reason": (reason_match.group(1).strip() if reason_match else "").strip() or "Recovered from text-format verifier response.",
        }
        normalized = self._normalize_verification_result(result)
        if self._is_valid_verification_result(normalized):
            return normalized
        return None

    def _build_prompts(
        self,
        target: str,
        profile: str,
        report_md: str,
        evidence: EvidenceStore,
        kg: KnowledgeGraph,
        evidence_summary: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        is_mcp_audit = self._is_mcp_audit(report_md=report_md, evidence=evidence)
        system_prompt = (
            "You are a strict verification judge for a security orchestration run. "
            "You validate the provided finding evidence; do not perform PoC execution. "
            + UNTRUSTED_DATA_SYSTEM_RULES
            + "Judge only from Codex-provided evidence, use likely or inconclusive when evidence is incomplete, and include exploitability conditions, blockers, missing evidence, and safe PoC constraints when possible. "
            "When code_context_present is false, act as a black-box vulnerability analyst: reconstruct the tested request surface, "
            "separate observations from causal proof, compare benign baselines with crafted inputs and negative controls, check repeatability, "
            "and identify contradictions or alternate explanations. Reflection, parser errors, status changes, latency changes, and scanner labels "
            "alone do not prove exploitability. Authorization findings require an identity/object boundary; time-based findings require repeated controls; "
            "blind findings require a correlated callback. Return candidate_assessments and concrete, bounded probe_recommendations for unresolved candidates. "
            + self._verification_json_contract()
        )
        if is_mcp_audit:
            system_prompt += _MCP_AUDIT_SUFFIX
        user_prompt = dumps_safe_json(
            {
                "target": target,
                "profile": profile,
                "audit_kind": "mcp_audit" if is_mcp_audit else "general",
                "report_excerpt": report_md[:4000],
                "kg_node_count": len(kg.nodes),
                "evidence_summary": evidence_summary or {},
                "offline_focus": build_offline_focus_bundle(
                    target=target, evidence=evidence, max_candidates=self.max_candidates
                ),
                "claims_count": len(evidence.claims_list()),
                "mcp_focus": self._mcp_focus_signals(kg) if is_mcp_audit else {},
                "scoring_policy": _SCORING_POLICY,
            },
            ensure_ascii=True,
            max_depth=12,
        )
        return system_prompt, user_prompt

    def _build_stage_prompts(
        self,
        stage_name: str,
        stage_goal: str,
        target: str,
        profile: str,
        report_md: str,
        evidence: EvidenceStore,
        kg: KnowledgeGraph,
        prior_stages: list[dict[str, Any]],
        evidence_summary: dict[str, Any] | None = None,
    ) -> tuple[str, str]:
        is_mcp_audit = self._is_mcp_audit(report_md=report_md, evidence=evidence)
        system_prompt = (
            "You are a strict verification judge for a security orchestration run. "
            "You validate the provided finding evidence; do not perform PoC execution. "
            + UNTRUSTED_DATA_SYSTEM_RULES
            + "Judge only from Codex-provided evidence, use likely or inconclusive when evidence is incomplete, and include exploitability conditions, blockers, missing evidence, and safe PoC constraints when possible. "
            "When code_context_present is false, act as a black-box vulnerability analyst: build an evidence chain from request surface to baseline, crafted input, negative control, repeated result, and impact. "
            "Treat reflection, error messages, response divergence, latency, and tool labels as hypotheses unless causal controls support them. "
            "For every unresolved candidate, return a structured candidate_assessment and the smallest safe probe_recommendation that could confirm or reject it. "
            f"Stage={stage_name}. {stage_goal} "
            + self._verification_json_contract(extra_keys=["approved", "needs_poc", "poc_focus", "rationale"])
            + " approved must be a boolean. needs_poc must be a boolean. poc_focus must be a short string. rationale must be a short string."
        )
        if is_mcp_audit:
            system_prompt += (
                " The target is an MCP audit. Focus on MCP transport exposure, listed tool risk, remote content trust boundaries, "
                "instruction-bearing tool output, and what exact follow-up PoC should be attempted next."
            )
        user_prompt = dumps_safe_json(
            {
                "stage": stage_name,
                "stage_goal": stage_goal,
                "target": target,
                "profile": profile,
                "audit_kind": "mcp_audit" if is_mcp_audit else "general",
                "report_excerpt": report_md[:4000],
                "kg_node_count": len(kg.nodes),
                "evidence_summary": evidence_summary or {},
                "offline_focus": build_offline_focus_bundle(
                    target=target, evidence=evidence, max_candidates=self.max_candidates
                ),
                "claims_count": len(evidence.claims_list()),
                "mcp_focus": self._mcp_focus_signals(kg) if is_mcp_audit else {},
                "prior_stages": prior_stages[-2:],
                "scoring_policy": _SCORING_POLICY,
            },
            ensure_ascii=True,
            max_depth=12,
        )
        return system_prompt, user_prompt

    def evaluate(self, target: str, profile: str, report_md: str, evidence: EvidenceStore, kg: KnowledgeGraph) -> dict[str, Any]:
        result = self._evaluate_verdict(target=target, profile=profile, report_md=report_md, evidence=evidence, kg=kg)
        findings = []
        for finding in confirm_findings(evidence):
            authoritative = dict(finding)
            authoritative["authority"] = "deterministic_confirmation"
            authoritative["llm_overridable"] = False
            findings.append(authoritative)
        result["confirmations"] = findings
        result["confirmation_summary"] = confirmation_summarize(findings)
        status_order = {"confirmed": 3, "likely": 2, "suspected": 1}
        strongest = max(
            (
                str(item.get("status", "")).lower()
                for item in findings
                if item.get("finding_kind") != "impact_evidence"
            ),
            key=lambda status: status_order.get(status, 0),
            default="inconclusive",
        )
        result["finding_verdict"] = strongest
        result["finding_decision_policy"] = {
            "authority": "deterministic_confirmation",
            "llm_can_override": False,
            "llm_verdict_scope": "overall run and evidence quality only",
        }
        result.update(build_run_outcomes(result, findings))
        return result

    def _evaluate_verdict(self, target: str, profile: str, report_md: str, evidence: EvidenceStore, kg: KnowledgeGraph) -> dict[str, Any]:
        baseline = self._heuristic_score(report_md=report_md, evidence=evidence)
        evidence_summary: dict[str, Any] | None = None
        summary_client: Any | None = self._instrument(LLMClient.from_env("SAGE_LLM"), "verification_summary") if self._summary_llm_configured() else None
        if summary_client is not None:
            try:
                if not self._acquire_llm_call("verification_summary"):
                    raise LLMClientError("LLM call budget exhausted before evidence summary")
                system_prompt, user_prompt = self._build_summarizer_prompts(
                    target=target,
                    profile=profile,
                    report_md=report_md,
                    evidence=evidence,
                    kg=kg,
                )
                raw_summary = summary_client.generate_json(system_prompt=system_prompt, user_prompt=user_prompt)
                if isinstance(raw_summary, dict):
                    evidence_summary = raw_summary
            except LLMClientError as exc:
                baseline["llm_error"] = f"evidence summarizer failed: {exc}"

        if self.llm is not None:
            self._instrument(self.llm, "verification")
            if not self._acquire_llm_call("verification"):
                baseline["llm_budget_exhausted"] = True
                return self._enforce_execution_requirement(baseline, profile=profile, evidence=evidence)
            try:
                system_prompt, user_prompt = self._build_prompts(
                    target=target,
                    profile=profile,
                    report_md=report_md,
                    evidence=evidence,
                    kg=kg,
                    evidence_summary=evidence_summary,
                )
                llm_result = self._normalize_verification_result(self.llm.generate_json(system_prompt=system_prompt, user_prompt=user_prompt))
                if not self._is_valid_verification_result(llm_result):
                    recovered = self._recover_text_verification(
                        client=self.llm,
                        target=target,
                        profile=profile,
                        report_md=report_md,
                        evidence=evidence,
                        kg=kg,
                        purpose="verification_recovery",
                    )
                    if recovered is not None:
                        llm_result = recovered
                if not self._is_valid_verification_result(llm_result):
                    raise LLMClientError("invalid verification schema from llm")
                llm_result["judge_mode"] = "llm"
                return self._enforce_execution_requirement(llm_result, profile=profile, evidence=evidence)
            except LLMClientError as exc:
                baseline["llm_error"] = str(exc)
                return self._enforce_execution_requirement(baseline, profile=profile, evidence=evidence)

        stages: list[dict[str, Any]] = []
        last_success: dict[str, Any] | None = None
        for stage_name, env_prefix, stage_goal in self._verification_stages():
            client = self._instrument(LLMClient.from_env(env_prefix), f"verification_{stage_name}")
            if not self._acquire_llm_call(f"verification_{stage_name}"):
                result = dict(last_success or baseline)
                stages.append(
                    {
                        "stage": stage_name,
                        "role": env_prefix,
                        "status": "skipped",
                        "error": "LLM call budget exhausted",
                    }
                )
                result["judge_mode"] = "llm_pipeline" if last_success else result.get("judge_mode", "heuristic")
                result["verification_stages"] = stages
                result["llm_budget_exhausted"] = True
                return self._enforce_execution_requirement(result, profile=profile, evidence=evidence)
            try:
                if stage_name == "verification":
                    system_prompt, user_prompt = self._build_prompts(
                        target=target,
                        profile=profile,
                        report_md=report_md,
                        evidence=evidence,
                        kg=kg,
                        evidence_summary=evidence_summary,
                    )
                else:
                    system_prompt, user_prompt = self._build_stage_prompts(
                        stage_name=stage_name,
                        stage_goal=stage_goal,
                        target=target,
                        profile=profile,
                        report_md=report_md,
                        evidence=evidence,
                        kg=kg,
                        prior_stages=stages,
                        evidence_summary=evidence_summary,
                    )
                llm_result = self._normalize_verification_result(client.generate_json(system_prompt=system_prompt, user_prompt=user_prompt))
                if not self._is_valid_verification_result(llm_result):
                    recovered = self._recover_text_verification(
                        client=client,
                        target=target,
                        profile=profile,
                        report_md=report_md,
                        evidence=evidence,
                        kg=kg,
                        purpose=f"verification_{stage_name}_recovery",
                    )
                    if recovered is not None:
                        llm_result = recovered
                if not self._is_valid_verification_result(llm_result):
                    raise LLMClientError(f"invalid verification schema from {env_prefix}")
                if last_success is not None:
                    # Claude triage often supplies the detailed black-box reasoning while a
                    # later PoC judge returns only the final score. Keep the richer analysis
                    # available to the orchestrator instead of burying it in stage history.
                    for key in ("analysis_mode", "candidate_assessments", "probe_recommendations"):
                        if not llm_result.get(key) and last_success.get(key):
                            llm_result[key] = last_success[key]
                    if not llm_result.get("next_actions") and last_success.get("next_actions"):
                        llm_result["next_actions"] = last_success["next_actions"]
                stages.append(
                    {
                        "stage": stage_name,
                        "role": env_prefix,
                        "status": "ok",
                        "result": llm_result,
                    }
                )
                last_success = llm_result
            except LLMClientError as exc:
                stages.append(
                    {
                        "stage": stage_name,
                        "role": env_prefix,
                        "status": "error",
                        "error": str(exc),
                    }
                )
                # A provider outage or malformed response in one role must not suppress the
                # independent later reviewer. Preserve the error and continue the pipeline.
                continue

        if last_success is None:
            result = dict(baseline)
            result["verification_stages"] = stages
            errors = [str(item.get("error", "")) for item in stages if item.get("status") == "error"]
            if errors:
                result["llm_error"] = "; ".join(errors)
            return self._enforce_execution_requirement(result, profile=profile, evidence=evidence)

        result = dict(last_success)
        result["judge_mode"] = "llm_pipeline" if len(stages) > 1 else "llm"
        result["verification_stages"] = stages
        errors = [str(item.get("error", "")) for item in stages if item.get("status") == "error"]
        if errors:
            result["llm_error"] = "; ".join(errors)
        return self._enforce_execution_requirement(result, profile=profile, evidence=evidence)

    @staticmethod
    def write_outputs(target: str, result: dict[str, Any], project_root: Path) -> dict[str, str]:
        return VerificationJudge.write_outputs_to_dir(target=target, result=result, out_dir=project_root / "artifacts" / target.replace("://", "_").replace("/", "_").replace(":", "_"))

    @staticmethod
    def write_outputs_to_dir(target: str, result: dict[str, Any], out_dir: Path) -> dict[str, str]:
        out_dir.mkdir(parents=True, exist_ok=True)
        json_path = out_dir / "verification.json"
        md_path = out_dir / "verification.md"

        write_text(str(json_path), json.dumps(result, indent=2, ensure_ascii=True))
        lines = [
            "# SAGE Verification",
            f"- finding_outcome: {(result.get('finding_outcome') or {}).get('status', result.get('finding_verdict', 'inconclusive'))}",
            f"- run_quality: {(result.get('run_quality') or {}).get('verdict', result.get('verdict'))}",
            f"- run_quality_score: {(result.get('run_quality') or {}).get('score', result.get('final_score'))}",
            f"- judge_mode: {result.get('judge_mode')}",
        ]
        if result.get("reason"):
            lines.append(f"- reason: {result.get('reason')}")
        confirmations = result.get("confirmations", []) or []
        root_findings = [item for item in confirmations if item.get("finding_kind") != "impact_evidence"]
        impact_evidence = [item for item in confirmations if item.get("finding_kind") == "impact_evidence"]
        if root_findings:
            summary = result.get("confirmation_summary", {}) or {}
            lines.extend([
                "",
                "## Confirmed Findings",
                f"- confirmed: {summary.get('confirmed', 0)}, likely: {summary.get('likely', 0)}, suspected: {summary.get('suspected', 0)}",
            ])
            for finding in root_findings:
                lines.append(
                    f"- [{finding.get('status', '-')}] {finding.get('vuln_class', '-')} "
                    f"(severity={finding.get('severity', '-')}, confidence={finding.get('confidence', '-')}): "
                    f"{finding.get('rationale', '')}"
                )
        if impact_evidence:
            lines.extend(["", "## Impact Evidence"])
            for finding in impact_evidence:
                root = finding.get("root_cause_class") or "unresolved root cause"
                lines.append(
                    f"- [{finding.get('status', '-')}] {finding.get('vuln_class', '-')} "
                    f"(impact of {root}, confidence={finding.get('confidence', '-')}): "
                    f"{finding.get('rationale', '')}"
                )
        lines.extend(["", "## Dimension Scores"])
        for key, value in (result.get("dimension_scores") or {}).items():
            lines.append(f"- {key}: {value}")
        stages = result.get("verification_stages", []) or []
        if stages:
            lines.extend(["", "## Verification Stages"])
            for item in stages:
                lines.append(f"- {item.get('stage', '-')}: {item.get('status', '-')} ({item.get('role', '-')})")
                if item.get("status") == "error" and item.get("error"):
                    lines.append(f"- error: {item.get('error')}")
        lines.append("")
        lines.append("## Next Actions")
        for item in result.get("next_actions", []):
            lines.append(f"- {item}")
        if result.get("llm_error"):
            lines.extend(["", "## LLM Error", f"- {result.get('llm_error')}"])
        write_text(str(md_path), "\n".join(lines))
        return {"json": str(json_path), "markdown": str(md_path)}
