from __future__ import annotations

from typing import Any
from pathlib import Path
import json

from sage.core.candidates import CandidateQueue
from sage.memory.evidence_store import EvidenceStore
from sage.utils.io import write_text


def _compact_text(text: str, limit: int = 700) -> str:
    compact = " ".join(str(text or "").split())
    if len(compact) <= limit:
        return compact
    return compact[: max(0, limit - 3)].rstrip() + "..."


def evidence_record_score(item: dict[str, Any]) -> dict[str, Any]:
    observations = item.get("observations", []) or []
    obs_types = {str(obs.get("type", "") or "") for obs in observations}
    obs_values = " ".join(str(obs.get("value", "") or "") for obs in observations).lower()
    stdout = str(item.get("stdout", "") or "")
    stdout_lower = stdout.lower()
    score = 0.0
    reasons: list[str] = []

    if int(item.get("exit_code") or 0) == 0:
        score += 0.15
        reasons.append("step succeeded")
    if "vuln" in obs_types:
        score += 0.35
        reasons.append("vulnerability observation")
    if "reflection" in obs_types:
        score += 0.2
        reasons.append("marker reflected")
    if "candidate_signal" in obs_types:
        score += 0.12
        reasons.append("passive candidate signal")
    if "attack_surface" in obs_types:
        score += 0.08
        reasons.append("interesting attack surface")
    if "auth_signal" in obs_types:
        score += 0.18
        reasons.append("auth boundary signal")
    if any(token in stdout_lower for token in ("uid=", "gid=", "root:x:0:0", "flag{", "secret", "token")):
        score += 0.3
        reasons.append("proof-like response marker")
    if any(token in obs_values for token in ("sql_error", "command_execution", "file_read", "valid_credentials")):
        score += 0.25
        reasons.append("high-impact deterministic marker")

    return {"score": round(min(score, 1.0), 3), "reasons": reasons[:6]}


def evidence_slice(item: dict[str, Any]) -> dict[str, Any]:
    step = item.get("step", {}) or {}
    params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
    scored = evidence_record_score(item)
    return {
        "evidence_id": item.get("evidence_id"),
        "tool": step.get("tool"),
        "target": step.get("target"),
        "request": {
            "method": params.get("method"),
            "url": params.get("url"),
            "path": params.get("path"),
            "params": params.get("params"),
            "data_keys": sorted(list((params.get("data") or {}).keys())) if isinstance(params.get("data"), dict) else [],
            "json_keys": sorted(list((params.get("json") or {}).keys())) if isinstance(params.get("json"), dict) else [],
        },
        "exit_code": item.get("exit_code"),
        "observations": [
            {"type": obs.get("type"), "value": obs.get("value"), "confidence": obs.get("confidence")}
            for obs in (item.get("observations", []) or [])[:12]
        ],
        "stdout_excerpt": _compact_text(str(item.get("stdout", "") or "")),
        "stderr_excerpt": _compact_text(str(item.get("stderr", "") or ""), limit=300),
        "deterministic_score": scored["score"],
        "score_reasons": scored["reasons"],
    }


def build_offline_focus_bundle(
    target: str,
    evidence: EvidenceStore,
    max_candidates: int | None = None,
    max_slices_per_candidate: int = 3,
) -> dict[str, Any]:
    queue = CandidateQueue.from_evidence(target=target, evidence=evidence, limit=max_candidates)
    evidence_by_id = {str(item.get("evidence_id")): item for item in evidence.to_list()}
    candidates: list[dict[str, Any]] = []
    for candidate in queue.candidates:
        slices = [
            evidence_slice(evidence_by_id[evidence_id])
            for evidence_id in candidate.evidence_ids[:max_slices_per_candidate]
            if evidence_id in evidence_by_id
        ]
        deterministic_scores = [item.get("deterministic_score", 0.0) for item in slices]
        candidates.append(
            {
                **candidate.to_dict(),
                "deterministic_evidence_score": round(max(deterministic_scores or [0.0]), 3),
                "evidence_slices": slices,
                "baron_task": "Judge whether this candidate is a real issue, a false positive, or needs a specific next probe.",
            }
        )
    return {
        "mode": "offline_zap_style",
        "target": target,
        "candidate_count": len(candidates),
        "candidates": candidates,
        "checks": {
            "remote_llm_required": False,
            "planner_strategy": "deterministic_passive_plus_scoped_active_probes",
            "llm_role": "local_candidate_verifier_only",
        },
    }


def write_candidate_files(bundle: dict[str, Any], out_dir: Path) -> dict[str, str]:
    root = out_dir / "findings"
    root.mkdir(parents=True, exist_ok=True)
    index_lines = [
        "# Offline Findings",
        f"- target: {bundle.get('target', '')}",
        f"- count: {bundle.get('candidate_count', 0)}",
        "",
    ]
    paths: dict[str, str] = {"root": str(root), "index": str(root / "index.md")}
    for candidate in bundle.get("candidates", []) or []:
        candidate_id = str(candidate.get("candidate_id", "candidate")).strip() or "candidate"
        candidate_dir = root / candidate_id
        evidence_dir = candidate_dir / "evidence"
        evidence_dir.mkdir(parents=True, exist_ok=True)
        candidate_json = candidate_dir / "candidate.json"
        summary_md = candidate_dir / "summary.md"
        write_text(str(candidate_json), json.dumps(candidate, indent=2, ensure_ascii=True))
        lines = [
            f"# {candidate_id}",
            f"- class: {candidate.get('vuln_class')}",
            f"- score: {candidate.get('score')}",
            f"- deterministic_evidence_score: {candidate.get('deterministic_evidence_score')}",
            f"- surface: {candidate.get('surface')}",
            f"- parameter: {candidate.get('parameter')}",
            f"- state: {candidate.get('state')}",
            "",
            "## Summary",
            str(candidate.get("summary", "")),
            "",
            "## Missing Evidence",
        ]
        missing = candidate.get("missing", []) or []
        if missing:
            lines.extend(f"- {item}" for item in missing)
        else:
            lines.append("- none recorded")
        lines.extend(["", "## Evidence Slices"])
        for index, evidence in enumerate(candidate.get("evidence_slices", []) or [], start=1):
            evidence_id = str(evidence.get("evidence_id") or f"evidence-{index}")
            evidence_path = evidence_dir / f"{index:02d}_{evidence_id}.json"
            write_text(str(evidence_path), json.dumps(evidence, indent=2, ensure_ascii=True))
            lines.append(
                f"- [{evidence_id}](evidence/{evidence_path.name}) "
                f"tool={evidence.get('tool')} score={evidence.get('deterministic_score')}"
            )
        write_text(str(summary_md), "\n".join(lines))
        index_lines.append(
            f"- [{candidate_id}]({candidate_id}/summary.md) "
            f"{candidate.get('vuln_class')} score={candidate.get('score')} surface={candidate.get('surface')}"
        )
        paths[candidate_id] = str(candidate_dir)
    write_text(str(root / "index.md"), "\n".join(index_lines))
    return paths
