from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sage.llm.client import LLMClient, LLMClientError
from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph
from sage.utils.io import write_text


@dataclass
class VerificationJudge:
    llm: LLMClient | None = None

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

    def _build_prompts(self, target: str, profile: str, report_md: str, evidence: EvidenceStore, kg: KnowledgeGraph) -> tuple[str, str]:
        system_prompt = (
            "You are a strict verification judge for a security orchestration run. "
            "Return only JSON with keys: verdict, final_score, dimension_scores, strengths, risks, next_actions. "
            "dimension_scores must include run_health, evidence_quality, report_quality, autonomy with integer 0-100."
        )
        compact_evidence = [
            {
                "evidence_id": item.get("evidence_id"),
                "tool": item.get("step", {}).get("tool"),
                "runner": item.get("runner"),
                "exit_code": item.get("exit_code"),
                "observations": len(item.get("observations", [])),
            }
            for item in evidence.to_list()[:50]
        ]
        user_prompt = json.dumps(
            {
                "target": target,
                "profile": profile,
                "report_excerpt": report_md[:4000],
                "kg_node_count": len(kg.nodes),
                "evidence": compact_evidence,
                "claims_count": len(evidence.claims_list()),
                "scoring_policy": {
                    "pass_threshold": 70,
                    "weights": {
                        "run_health": 0.4,
                        "evidence_quality": 0.25,
                        "report_quality": 0.2,
                        "autonomy": 0.15,
                    },
                },
            },
            ensure_ascii=True,
        )
        return system_prompt, user_prompt

    def evaluate(self, target: str, profile: str, report_md: str, evidence: EvidenceStore, kg: KnowledgeGraph) -> dict[str, Any]:
        baseline = self._heuristic_score(report_md=report_md, evidence=evidence)

        client = self.llm or LLMClient()
        try:
            system_prompt, user_prompt = self._build_prompts(
                target=target,
                profile=profile,
                report_md=report_md,
                evidence=evidence,
                kg=kg,
            )
            llm_result = client.generate_json(system_prompt=system_prompt, user_prompt=user_prompt)
            llm_result["judge_mode"] = "llm"
            return llm_result
        except LLMClientError as exc:
            baseline["llm_error"] = str(exc)
            return baseline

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
            f"- verdict: {result.get('verdict')}",
            f"- final_score: {result.get('final_score')}",
            f"- judge_mode: {result.get('judge_mode')}",
            "",
            "## Dimension Scores",
        ]
        for key, value in (result.get("dimension_scores") or {}).items():
            lines.append(f"- {key}: {value}")
        lines.append("")
        lines.append("## Next Actions")
        for item in result.get("next_actions", []):
            lines.append(f"- {item}")
        if result.get("llm_error"):
            lines.extend(["", "## LLM Error", f"- {result.get('llm_error')}"])
        write_text(str(md_path), "\n".join(lines))
        return {"json": str(json_path), "markdown": str(md_path)}
