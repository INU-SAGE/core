from __future__ import annotations

import curses
import json
import locale
import logging
import os
from pathlib import Path
import socket
import time
import textwrap
import threading
import unicodedata
from typing import Callable
from urllib.parse import urlparse

from sage.core.mcp_audit import MCPAuditRunner
from sage.core.candidates import CandidateQueue
from sage.core.orchestrator import SAGECoreOrchestrator
from sage.core.verifier import VerificationJudge
from sage.execution.browser_runner import BrowserRunner
from sage.execution.interactive_login import CapturedBrowserSession, capture_interactive_login
from sage.llm.client import LLMClient
from sage.llm.client import LLMClientError
from sage.llm.prompt_safety import UNTRUSTED_DATA_SYSTEM_RULES, dumps_safe_json
from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph
from sage.reporting.report_html import build_html_report
from sage.reporting.report_md import build_markdown_report
from sage.targets import detect_mcp_endpoint
from sage.targets import detect_target_spec
from sage.utils.io import read_text
from sage.utils.io import write_text

locale.setlocale(locale.LC_ALL, "")


def _artifact_key(target: str) -> str:
    return target.replace("://", "_").replace("/", "_").replace(":", "_")


def _artifact_dir(target: str) -> Path:
    root = Path(__file__).resolve().parents[1]
    return root / "artifacts" / _artifact_key(target) / "latest"


def _target_root_dir(target: str) -> Path:
    root = Path(__file__).resolve().parents[1]
    return root / "artifacts" / _artifact_key(target)


def _select_artifact_dir(target: str) -> tuple[Path, str]:
    target_root = _target_root_dir(target)
    candidates = [
        (target_root / "latest-mcp-audit", "mcp"),
        (target_root / "latest", "default"),
    ]
    existing = []
    for path, mode in candidates:
        if path.exists() and any(path.iterdir()):
            existing.append((path, mode))
    if not existing:
        return _artifact_dir(target), "default"
    existing.sort(key=lambda item: item[0].stat().st_mtime, reverse=True)
    return existing[0]


def _load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(read_text(str(path)))
    except Exception:
        return default


def _classify_target(raw_target: str) -> tuple[str, str]:
    value = raw_target.strip()
    if not value:
        raise ValueError("target is empty")

    spec = detect_target_spec(value)
    if spec.kind == "repo":
        return "repo", spec.normalized
    if spec.kind == "file":
        return "file", Path(spec.normalized).as_uri()
    if spec.kind == "web":
        return "web", spec.normalized

    parsed = urlparse(value)
    if "://" in value:
        raise ValueError(f"unsupported target scheme: {parsed.scheme or 'unknown'}")
    raise ValueError("enter a local file path, local repository path, or an http/https target")


def _scenario_for_target_kind(target_kind: str) -> str:
    if target_kind == "repo":
        return "repo_audit"
    return "default"


def _normalize_context_target(raw_context: str) -> str:
    value = str(raw_context or "").strip()
    if not value:
        return ""
    spec = detect_target_spec(value)
    if spec.kind == "repo":
        return spec.normalized
    if spec.kind == "file":
        return str(Path(spec.normalized).resolve().parent)
    raise ValueError("context must be a local repository path or a local file inside that repository")


def _profile_for_scan(target_kind: str, instruction: str, context_root: str = "") -> str:
    text = str(instruction or "").strip().lower()
    if target_kind == "repo" and text:
        return "exploit"
    if target_kind == "web" and str(context_root or "").strip():
        return "exploit"
    if text and any(
        token in text
        for token in (
            "poc",
            "solve",
            "flag",
            "exploit",
            "script",
            "helper",
            "agent_shell",
            "oracle",
            "padding",
            "cbc",
            "aes",
            "decrypt",
            "recover",
            "extract",
            "secret",
        )
    ):
        return "exploit"
    return "safe"


def _scope_allowlist_for_scan(target: str, target_kind: str, profile: str) -> list[str]:
    if target_kind != "web" or profile != "exploit":
        return []
    spec = detect_target_spec(target)
    if spec.kind != "web":
        return []
    host = urlparse(spec.normalized).hostname
    return [host] if host else []


def _is_wargame_text(text: str) -> bool:
    lowered = str(text or "").lower()
    return any(token in lowered for token in ("flag", "flag.txt", "wargame", "ctf", "dreamhack"))


def _recent_chat_notes(chat_history: list[dict], limit: int = 4) -> str:
    notes: list[str] = []
    for item in chat_history[-limit:]:
        role = str(item.get("role", "")).strip().lower()
        content = " ".join(str(item.get("content", "") or "").split())
        if not content:
            continue
        prefix = "user" if role == "user" else "assistant"
        notes.append(f"{prefix}: {content[:240]}")
    return "\n".join(notes)


def _compose_operator_instruction(command: str, description: str, chat_history: list[dict]) -> str:
    command_text = str(command or "").strip()
    description_text = str(description or "").strip()
    chat_notes = _recent_chat_notes(chat_history)
    parts: list[str] = []
    if command_text:
        parts.append(f"Primary objective: {command_text}")
    if description_text:
        parts.append(f"Problem description: {description_text}")
    if chat_notes:
        parts.append("Recent operator notes:\n" + chat_notes)
    combined = "\n\n".join(parts).strip()
    if _is_wargame_text(f"{command_text}\n{description_text}\n{chat_notes}"):
        prefix = (
            "Wargame mode: prioritize discovering the shortest valid exploit chain, extracting the real flag or flag.txt value, "
            "and proving it with executable evidence. Prefer concrete credentials, secrets, tokens, and flag-bearing endpoints over broad reconnaissance."
        )
        return f"{prefix}\n\n{combined}".strip()
    return combined


def _looks_like_mcp_target(target: str) -> bool:
    parsed = urlparse(str(target or "").strip())
    if parsed.scheme not in {"http", "https"}:
        return False
    path = (parsed.path or "").rstrip("/")
    if path.endswith("/mcp") or path == "/mcp":
        return True
    return "mcp" in (parsed.path or "").lower()


def _should_use_mcp_audit(target: str, target_kind: str) -> bool:
    if target_kind != "web":
        return False
    detection = detect_mcp_endpoint(target, timeout_sec=2)
    if detection.is_mcp:
        return True
    return _looks_like_mcp_target(target)


def _artifact_is_fresh(out_dir: Path, min_mtime: float | None) -> bool:
    if min_mtime is None:
        return True
    candidates = [
        out_dir / "snapshot.json",
        out_dir / "runlog.json",
        out_dir / "runlog.summary.md",
        out_dir / "report.md",
        out_dir / "verification.json",
    ]
    existing = [path for path in candidates if path.exists()]
    if not existing:
        return False
    latest_mtime = max(path.stat().st_mtime for path in existing)
    return latest_mtime >= min_mtime


def _load_artifacts(target: str, min_mtime: float | None = None) -> dict:
    out_dir, artifact_mode = _select_artifact_dir(target)
    if not _artifact_is_fresh(out_dir, min_mtime):
        return {
            "summary": "",
            "runlog": [],
            "snapshot": {"status": "running"},
            "verification": {},
            "artifact_mode": artifact_mode,
        }
    summary_path = out_dir / "runlog.summary.md"
    runlog_path = out_dir / "runlog.json"
    snapshot_path = out_dir / "snapshot.json"
    verification_path = out_dir / "verification.json"
    report_path = out_dir / ("mcp_audit.md" if artifact_mode == "mcp" else "report.md")
    summary_text = summary_path.read_text(encoding="utf-8") if summary_path.exists() else ""
    if not summary_text:
        summary_text = report_path.read_text(encoding="utf-8") if report_path.exists() else "No runlog summary found. Run a scan first."

    return {
        "summary": summary_text,
        "runlog": _load_json(runlog_path, []),
        "snapshot": _load_json(snapshot_path, {}),
        "verification": _load_json(verification_path, {}),
        "artifact_mode": artifact_mode,
    }


def _merge_artifacts(primary: dict, context: dict) -> dict:
    merged = {
        "summary": "",
        "runlog": list(context.get("runlog", [])) + list(primary.get("runlog", [])),
        "snapshot": dict(primary.get("snapshot", {})),
        "verification": primary.get("verification", {}),
        "artifact_mode": primary.get("artifact_mode", "default"),
    }
    primary_summary = str(primary.get("summary", "") or "").strip()
    context_summary = str(context.get("summary", "") or "").strip()
    if primary_summary and context_summary:
        merged["summary"] = f"{primary_summary}\n\n## Local Context Summary\n{context_summary}"
    else:
        merged["summary"] = primary_summary or context_summary

    primary_snapshot = dict(primary.get("snapshot", {}) or {})
    context_snapshot = dict(context.get("snapshot", {}) or {})
    primary_kg = dict(primary_snapshot.get("kg", {}) or {})
    context_kg = dict(context_snapshot.get("kg", {}) or {})
    merged_nodes = dict(context_kg.get("nodes", {}) or {})
    merged_nodes.update(primary_kg.get("nodes", {}) or {})
    merged_edges = list(context_kg.get("edges", []) or [])
    for edge in primary_kg.get("edges", []) or []:
        if edge not in merged_edges:
            merged_edges.append(edge)
    merged_snapshot = dict(primary_snapshot)
    merged_snapshot["kg"] = {"nodes": merged_nodes, "edges": merged_edges}
    merged["snapshot"] = merged_snapshot
    return merged


def _context_hypothesis_instruction(kg: KnowledgeGraph, evidence: EvidenceStore) -> str:
    hints: list[str] = []
    for node_key in list((kg.nodes or {}).keys()):
        text = str(node_key or "")
        if any(token in text.lower() for token in ("risky_symbol:", "code_snippet:", "endpoint:", "parameter:", "auth_surface:")):
            hints.append(text)
        if len(hints) >= 8:
            break
    if len(hints) < 8:
        for item in evidence.to_list():
            for obs in item.get("observations", []) or []:
                obs_type = str(obs.get("type", "")).strip().lower()
                value = str(obs.get("value", "") or "").strip()
                if not value:
                    continue
                if obs_type in {"risky_symbol", "code_snippet", "endpoint", "parameter", "auth_surface"}:
                    hints.append(f"{obs_type}:{value}")
                if len(hints) >= 8:
                    break
            if len(hints) >= 8:
                break
    deduped: list[str] = []
    seen: set[str] = set()
    for hint in hints:
        short = hint[:180]
        if short in seen:
            continue
        seen.add(short)
        deduped.append(short)
    if not deduped:
        return ""
    joined = "; ".join(deduped[:6])
    return (
        "Context-derived hypothesis: use the local codebase as the primary guide for web validation. "
        "Treat the provided target URL and port as authoritative, avoid generic SSH or subdomain reconnaissance unless required, "
        f"and prioritize these repo-derived leads first: {joined}"
    )


def _effective_runtime_artifacts(snapshot: dict, verification: dict, running: bool) -> tuple[dict, dict]:
    if not running:
        return snapshot, verification
    live_snapshot = dict(snapshot or {})
    live_snapshot["status"] = "running"
    return live_snapshot, {}


def _load_snapshot_graph(snapshot: dict) -> tuple[dict, list]:
    kg = snapshot.get("kg", {})
    return kg.get("nodes", {}) or {}, kg.get("edges", []) or []


def _render_lines(text: str, width: int, limit: int) -> list[str]:
    if width <= 1 or limit <= 0:
        return []
    rendered: list[str] = []
    for raw in text.splitlines() or [""]:
        wrapped = _wrap_display_text(raw, width)
        rendered.extend(wrapped or [""])
        if len(rendered) >= limit:
            return rendered[:limit]
    return rendered[:limit]


def _display_width(text: str) -> int:
    total = 0
    for ch in text:
        if unicodedata.combining(ch):
            continue
        total += 2 if unicodedata.east_asian_width(ch) in {"W", "F"} else 1
    return total


def _truncate_display_width(text: str, width: int) -> str:
    if width <= 0:
        return ""
    out: list[str] = []
    used = 0
    for ch in text:
        ch_width = 0 if unicodedata.combining(ch) else (2 if unicodedata.east_asian_width(ch) in {"W", "F"} else 1)
        if used + ch_width > width:
            break
        out.append(ch)
        used += ch_width
    return "".join(out)


def _tail_display_width(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if _display_width(text) <= width:
        return text
    out: list[str] = []
    used = 0
    for ch in reversed(text):
        ch_width = 0 if unicodedata.combining(ch) else (2 if unicodedata.east_asian_width(ch) in {"W", "F"} else 1)
        if used + ch_width > width:
            break
        out.append(ch)
        used += ch_width
    return "".join(reversed(out))


def _wrap_display_text(text: str, width: int) -> list[str]:
    if width <= 1:
        return [""]
    if not text:
        return [""]

    wrapped: list[str] = []
    remaining = text
    while remaining:
        if _display_width(remaining) <= width:
            wrapped.append(remaining)
            break
        chunk = _truncate_display_width(remaining, width)
        if not chunk:
            break
        split_at = chunk.rfind(" ")
        if split_at > 0 and split_at >= len(chunk) // 2:
            line = chunk[:split_at]
            remaining = remaining[split_at + 1 :]
        else:
            line = chunk
            remaining = remaining[len(chunk) :]
        wrapped.append(line)
    return wrapped or [""]


def _render_input_value(stdscr, y: int, x: int, value: str, width: int) -> None:
    visible = _tail_display_width(value, width)
    stdscr.addnstr(y, x, visible, max(0, width))
    visible_width = _display_width(visible)
    padding = max(0, width - visible_width)
    if padding:
        stdscr.addstr(y, x + visible_width, " " * padding)


def _render_box(stdscr, top: int, left: int, height: int, width: int, title: str, lines: list[str]) -> None:
    if height < 3 or width < 8:
        return
    win = stdscr.derwin(height, width, top, left)
    win.box()
    title_text = f" {title} "
    win.addnstr(0, 2, title_text, max(0, width - 4), curses.A_BOLD)
    body_height = height - 2
    body_width = width - 2
    for idx, line in enumerate(lines[:body_height]):
        win.addstr(1 + idx, 1, _truncate_display_width(line, body_width))


def _render_chat_box(
    stdscr,
    top: int,
    left: int,
    height: int,
    width: int,
    title: str,
    lines: list[str],
) -> None:
    if height < 3 or width < 8:
        return
    win = stdscr.derwin(height, width, top, left)
    win.box()
    title_text = f" {title} "
    win.addnstr(0, 2, title_text, max(0, width - 4), curses.A_BOLD)
    body_height = height - 2
    body_width = width - 2
    for idx, line in enumerate(lines[:body_height]):
        attr = curses.A_NORMAL
        if line.startswith("LLM:"):
            attr = curses.color_pair(2) | curses.A_BOLD
        elif line.startswith("You:"):
            attr = curses.color_pair(1) | curses.A_BOLD
        win.addstr(1 + idx, 1, _truncate_display_width(line, body_width), attr)


def _contains_hangul(text: str) -> bool:
    return any("\uac00" <= ch <= "\ud7a3" for ch in text)


def _summarize_planner_rationale(text: str, limit: int = 120) -> str:
    compact = " ".join((text or "").split())
    if not compact:
        return ""
    compact = compact.replace("The initial scan", "Initial scan")
    compact = compact.replace("The initial bootstrap tool has completed successfully.", "Bootstrap completed.")
    compact = compact.replace("To further assess the security posture, ", "")
    compact = compact.replace("The next steps should focus on ", "Next: ")
    if len(compact) <= limit:
        return compact
    return compact[: max(0, limit - 3)].rstrip() + "..."


def _live_summary_title(snapshot: dict, verification: dict) -> str:
    if verification and snapshot.get("status") != "running":
        return "Verification"
    if snapshot.get("status") == "running":
        return "Live Summary"
    return "Verification"


def _short_target(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return "-"
    parsed = urlparse(text)
    if parsed.scheme in {"http", "https", "file"}:
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        if parsed.netloc:
            return f"{parsed.netloc}{path}"
        return path
    return text


def _step_action_summary(item: dict) -> str:
    tool = str(item.get("tool", "") or "")
    params = item.get("params", {}) or {}
    if tool == "http_request":
        method = str(params.get("method", "GET")).upper()
        raw_url = str(params.get("url") or "")
        if not raw_url:
            path = str(params.get("path") or "")
            target = str(item.get("target") or "")
            if path and target.startswith(("http://", "https://")):
                raw_url = target.rstrip("/") + (path if path.startswith("/") else f"/{path}")
        target_text = _short_target(raw_url or item.get("target", ""))
        extras: list[str] = []
        query_params = params.get("params", {}) or {}
        body_data = params.get("data", {}) or {}
        if isinstance(query_params, dict) and query_params:
            extras.append("q=" + ",".join(f"{k}={v}" for k, v in list(query_params.items())[:2]))
        if isinstance(body_data, dict) and body_data:
            extras.append("body=" + ",".join(f"{k}={v}" for k, v in list(body_data.items())[:2]))
        return " ".join(part for part in [method, target_text, " ".join(extras).strip()] if part).strip()
    if tool == "form_submit":
        action = _short_target(str(params.get("action") or item.get("target", "")))
        method = str(params.get("method", "POST")).upper()
        fields = params.get("fields", {}) or {}
        if isinstance(fields, dict) and fields:
            preview = ",".join(f"{k}={v}" for k, v in list(fields.items())[:2])
            return f"{method} {action} fields={preview}"
        return f"{method} {action}"
    if tool == "browser_visit":
        target_text = _short_target(str(params.get("url") or item.get("target", "")))
        return f"OPEN {target_text}"
    if tool == "agent_shell":
        command = str(params.get("command") or "")
        compact = " ".join(command.split())
        if len(compact) > 70:
            compact = compact[:67].rstrip() + "..."
        return compact or "shell"
    return ""


def _status_lines(
    snapshot: dict,
    runlog: list[dict],
    verification: dict,
    artifact_mode: str,
    width: int,
    height: int,
) -> list[str]:
    status = snapshot.get("status", "idle")
    remaining = len(snapshot.get("remaining_plan", []) or [])
    tool_health = snapshot.get("tool_health", {}) or {}
    judge_mode = verification.get("judge_mode", "-")
    score = verification.get("final_score", "-")
    phase = "idle"
    if status == "running":
        phase = "executing" if remaining > 0 else "finalizing"
    elif status == "completed":
        phase = "completed"
    lines = [
        f"status: {status}",
        f"phase: {phase}",
        f"mode: {artifact_mode}",
        f"steps: {len(runlog)} total / {remaining} remaining",
        f"verification: score={score} mode={judge_mode}",
    ]
    if runlog:
        last = runlog[-1]
        lines.append(
            "last: "
            f"{last.get('tool', '-')} exit={last.get('exit_code', '-')} "
            f"runner={last.get('runner', '-')}"
        )
    if tool_health:
        for tool, data in sorted(tool_health.items())[: max(0, height - len(lines))]:
            ok = data.get("ok")
            fail = data.get("fail")
            if ok is None and fail is None:
                ok = data.get("runs", 0) - data.get("failures", 0)
                fail = data.get("failures", 0)
            lines.append(f"{tool}: ok={ok} fail={fail}")
    return _render_lines("\n".join(lines), width, height)


def _timeline_lines(runlog: list[dict], width: int, height: int) -> list[str]:
    if not runlog:
        return ["No runlog yet."]
    lines = []
    for item in runlog[-height:]:
        lines.append(
            f"{item.get('tool', '-'):10} exit={item.get('exit_code', '-')} "
            f"obs={item.get('observations', 0)} runner={item.get('runner', '-')}"
        )
        target_text = _short_target(item.get("target", ""))
        if target_text != "-":
            lines.append(f"  target={target_text}")
        action_summary = _step_action_summary(item)
        if action_summary:
            lines.append(f"  action={action_summary}")
    return _render_lines("\n".join(lines), width, height)


def _finding_lines(nodes: dict, width: int, height: int) -> list[str]:
    if not nodes:
        return ["No findings yet."]
    grouped: dict[str, list[str]] = {
        "repo": [],
        "language": [],
        "risky": [],
        "symbol": [],
        "code": [],
        "service": [],
        "endpoint": [],
        "parameter": [],
        "form": [],
        "auth": [],
        "api": [],
        "control": [],
        "reflection": [],
        "vuln": [],
        "capability": [],
        "exposure": [],
        "other": [],
    }
    for key, node in nodes.items():
        obs_type = str(node.get("type", "other"))
        if obs_type in {"repo", "source_file_count"}:
            bucket = "repo"
        elif obs_type in {"language"}:
            bucket = "language"
        elif obs_type in {"risky_symbol"}:
            bucket = "risky"
        elif obs_type in {"symbol", "symbol_match"}:
            bucket = "symbol"
        elif obs_type in {"code_snippet"}:
            bucket = "code"
        elif obs_type in {"parameter"}:
            bucket = "parameter"
        elif obs_type in {"form"}:
            bucket = "form"
        elif obs_type in {"auth_surface", "auth_signal"}:
            bucket = "auth"
        elif obs_type in {"api_finding"}:
            bucket = "api"
        elif obs_type in {"security_control"}:
            bucket = "control"
        elif obs_type in {"reflection"}:
            bucket = "reflection"
        elif obs_type in grouped:
            bucket = obs_type
        else:
            bucket = "other"
        grouped[bucket].append(f"{key} c={node.get('confidence', 0)}")

    lines: list[str] = []
    for bucket in ["vuln", "capability", "exposure", "repo", "language", "risky", "symbol", "code", "service", "endpoint", "parameter", "form", "auth", "api", "control", "reflection", "other"]:
        values = grouped[bucket]
        if not values:
            continue
        lines.append(f"[{bucket}]")
        if bucket == "code":
            lines.extend(values[:2])
        elif bucket == "risky":
            lines.extend(values[:5])
        elif bucket in {"endpoint", "parameter", "form", "auth", "api", "control", "reflection", "vuln", "capability", "exposure"}:
            lines.extend(values[:4])
        elif bucket == "symbol":
            lines.extend(values[:5])
        else:
            lines.extend(values[:3])
    return _render_lines("\n".join(lines), width, height)


def _verification_lines(verification: dict, summary: str, width: int, height: int) -> list[str]:
    if verification:
        lines = [
            f"verdict: {verification.get('verdict', '-')}",
            f"final_score: {verification.get('final_score', '-')}",
            f"judge_mode: {verification.get('judge_mode', '-')}",
        ]
        strengths = verification.get("strengths", []) or []
        if strengths:
            lines.append("confirmed:")
            lines.extend(f"- {item}" for item in strengths[:3])
        stages = verification.get("verification_stages", []) or []
        if stages:
            lines.append(f"stages: {len(stages)}")
            for item in stages[:3]:
                lines.append(f"{item.get('stage', '-')}: {item.get('status', '-')}")
        llm_error = str(verification.get("llm_error", "") or "").strip()
        if verification.get("judge_mode") == "heuristic":
            lines.append(f"llm: {'unavailable' if llm_error else 'not used'}")
        if llm_error:
            lines.append(f"llm_error: {llm_error}")
        for key, value in (verification.get("dimension_scores") or {}).items():
            lines.append(f"{key}: {value}")
        next_actions = verification.get("next_actions", []) or []
        if next_actions:
            lines.append("next:")
            lines.extend(f"- {item}" for item in next_actions[:3])
        return _render_lines("\n".join(lines), width, height)
    if summary and summary.strip() and "runlog summary" in summary.lower():
        lines = ["live: verification pending until run completes", ""]
        lines.extend(summary.splitlines()[: max(0, height - 2)])
        return _render_lines("\n".join(lines), width, height)
    return _render_lines(summary, width, height)


def _graph_lines(nodes: dict, edges: list, width: int, height: int) -> list[str]:
    lines: list[str] = []
    node_keys = list(nodes.keys())
    if not node_keys:
        lines.append("no graph data yet")
        return lines[:height]

    if edges:
        for edge in edges[:height]:
            src = edge.get("from", "?")
            rel = edge.get("relation", "->")
            dst = edge.get("to", "?")
            lines.append(f"{src} -[{rel}]-> {dst}")
    else:
        lines.append("edges: none")
        for key in node_keys[: max(0, height - 1)]:
            conf = nodes.get(key, {}).get("confidence", 0)
            lines.append(f"* {key} (c={conf})")
    return _render_lines("\n".join(lines), width, height)


def _planner_lines(snapshot: dict, runlog: list[dict], width: int, height: int) -> list[str]:
    lines: list[str] = []
    for item in runlog[-3:]:
        tool = item.get("tool", "-")
        source = item.get("planner_source", "bootstrap")
        lines.append(f"done: {tool} via {source}")
        rationale = _summarize_planner_rationale(
            str(item.get("planner_rationale", "") or item.get("rationale", {}).get("hypothesis", ""))
        )
        if rationale:
            lines.append(f"why: {rationale}")
        review_rationale = _summarize_planner_rationale(str(item.get("planner_review_rationale", "") or ""))
        if review_rationale:
            lines.append(f"review: {review_rationale}")
    remaining = snapshot.get("remaining_plan", []) or []
    if remaining:
        lines.append("pending:")
        for step in remaining[:3]:
            tool = step.get("tool", "-")
            source = step.get("planner_source", "heuristic")
            lines.append(f"- {tool} via {source}")
            rationale = _summarize_planner_rationale(str(step.get("planner_rationale", "") or ""))
            if rationale:
                lines.append(f"  {rationale}")
            review_rationale = _summarize_planner_rationale(str(step.get("planner_review_rationale", "") or ""))
            if review_rationale:
                lines.append(f"  review: {review_rationale}")
    if not lines:
        lines.append("No planner trace yet.")
    return _render_lines("\n".join(lines), width, height)


def _chat_buffer_lines(history: list[dict[str, str]], width: int) -> list[str]:
    if not history:
        return ["No chat yet. Press Tab to focus chat, type a prompt, then Enter."]
    lines: list[str] = []
    for item in history:
        role = item.get("role", "assistant")
        prefix = "You" if role == "user" else "LLM"
        lines.append(f"{prefix}: {item.get('content', '')}")
        lines.append("")
    return _render_lines("\n".join(lines), width, 10000)


def _chat_lines(history: list[dict[str, str]], width: int, height: int, scroll_offset: int) -> list[str]:
    buffer_lines = _chat_buffer_lines(history, width)
    if not buffer_lines:
        return []
    if len(buffer_lines) <= height:
        return buffer_lines[:height]
    max_offset = max(0, len(buffer_lines) - height)
    start = max(0, min(scroll_offset, max_offset))
    end = start + height
    return buffer_lines[start:end]


def _clamp_chat_scroll(history: list[dict[str, str]], width: int, height: int, scroll_offset: int) -> int:
    buffer_lines = _chat_buffer_lines(history, width)
    max_offset = max(0, len(buffer_lines) - max(0, height))
    return max(0, min(scroll_offset, max_offset))


def _append_input(current: str, key) -> str:
    if isinstance(key, str) and key.isprintable():
        return current + key
    return current


def _is_refresh_key(key) -> bool:
    return key in ("\x12", curses.KEY_F5)


def _next_focus(current: str) -> str:
    order = ("target", "context", "command", "description", "chat")
    try:
        idx = order.index(current)
    except ValueError:
        return "target"
    return order[(idx + 1) % len(order)]


def _aggregate_tool_health(runlog: list[dict]) -> dict[str, dict[str, int]]:
    health: dict[str, dict[str, int]] = {}
    for item in runlog:
        tool = str(item.get("tool", "") or "")
        if not tool:
            continue
        bucket = health.setdefault(tool, {"runs": 0, "failures": 0, "ok": 0, "fail": 0})
        bucket["runs"] += 1
        exit_code = int(item.get("exit_code", 1))
        if exit_code == 0:
            bucket["ok"] += 1
        else:
            bucket["fail"] += 1
            bucket["failures"] += 1
    return health


def _write_local_file_artifacts(target: str) -> dict[str, str]:
    kg = KnowledgeGraph()
    evidence = EvidenceStore()
    runner = BrowserRunner()
    step = {
        "tool": "browser_visit",
        "target": target,
        "params": {"url": target},
        "time_based": True,
    }
    result = runner.run(step, {})
    observations = result.get("observations", [])
    for obs in observations:
        obs.setdefault("source_tool", "browser_visit")
    evidence_item = evidence.add(step, result, observations)
    kg.apply_evidence(evidence_item)
    claims = SAGECoreOrchestrator._build_claims(step, evidence_item["evidence_id"], observations)
    evidence.add_claims(claims)
    candidate_queue = CandidateQueue.from_evidence(target=target, evidence=evidence)

    target_root = _target_root_dir(target)
    target_root.mkdir(parents=True, exist_ok=True)
    out_dir = SAGECoreOrchestrator._next_run_dir(target_root)
    out_dir.mkdir(parents=True, exist_ok=True)
    report_md = build_markdown_report(
        target=target,
        kg=kg,
        evidence=evidence,
        candidates=candidate_queue.to_dict().get("candidates", []),
    )
    report_html = build_html_report(
        target=target,
        kg=kg,
        evidence=evidence,
        candidates=candidate_queue.to_dict().get("candidates", []),
        report_md=report_md,
    )
    run_logs = [
        {
            "tool": "browser_visit",
            "runner": result.get("runner"),
            "exit_code": result.get("exit_code"),
            "observations": len(observations),
            "cached": bool(result.get("cached", False)),
        }
    ]
    snapshot = {
        "status": "completed",
        "remaining_plan": [],
        "run_logs": run_logs,
        "kg": kg.to_dict(),
        "evidence": evidence.to_list(),
        "claims": evidence.claims_list(),
        "planner_retry_count": {},
        "tool_health": {
            "browser_visit": {
                "runs": 1,
                "failures": 0 if int(result.get("exit_code", 1)) == 0 else 1,
            }
        },
    }

    md_path = out_dir / "report.md"
    html_path = out_dir / "report.html"
    runlog_path = out_dir / "runlog.json"
    runlog_summary_path = out_dir / "runlog.summary.md"
    snapshot_path = out_dir / "snapshot.json"
    write_text(str(md_path), report_md)
    write_text(str(html_path), report_html)
    write_text(str(runlog_path), json.dumps(run_logs, ensure_ascii=True))
    write_text(str(runlog_summary_path), SAGECoreOrchestrator._summarize_run_logs(run_logs))
    write_text(str(snapshot_path), json.dumps(snapshot, ensure_ascii=True))
    SAGECoreOrchestrator._sync_latest_dir(
        target_root=target_root,
        out_dir=out_dir,
        file_names=["report.md", "report.html", "runlog.json", "runlog.summary.md", "snapshot.json"],
    )

    verification = VerificationJudge().evaluate(
        target=target,
        profile="safe",
        report_md=report_md,
        evidence=evidence,
        kg=kg,
    )
    report_md = build_markdown_report(
        target=target,
        kg=kg,
        evidence=evidence,
        candidates=candidate_queue.to_dict().get("candidates", []),
        verification=verification,
    )
    report_html = build_html_report(
        target=target,
        kg=kg,
        evidence=evidence,
        candidates=candidate_queue.to_dict().get("candidates", []),
        report_md=report_md,
    )
    write_text(str(md_path), report_md)
    write_text(str(html_path), report_html)
    verification_paths = VerificationJudge.write_outputs_to_dir(
        target=target,
        result=verification,
        out_dir=out_dir,
    )
    SAGECoreOrchestrator._sync_latest_dir(
        target_root=target_root,
        out_dir=out_dir,
        file_names=["report.md", "report.html", "runlog.json", "runlog.summary.md", "snapshot.json", "verification.json", "verification.md"],
    )
    return {
        "report_md": str(md_path),
        "report_html": str(html_path),
        "runlog": str(runlog_path),
        "snapshot": str(snapshot_path),
        "verification_json": verification_paths["json"],
        "verification_md": verification_paths["markdown"],
    }


def _capture_tui_login(target: str) -> CapturedBrowserSession:
    target_kind, normalized_target = _classify_target(target)
    if target_kind != "web":
        raise ValueError("interactive login requires an http/https target")
    return capture_interactive_login(
        target=normalized_target,
        login_url=normalized_target,
        identity_name="primary",
        browser_channel="chromium",
        timeout_sec=300,
    )


def _check_burp_endpoint(endpoint: str, timeout_sec: float = 1.0) -> str:
    normalized = str(endpoint or "http://127.0.0.1:9876").strip().rstrip("/")
    parsed = urlparse(normalized)
    host = str(parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"} or host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("Burp MCP endpoint must be a loopback http/https URL")
    port = int(parsed.port or (443 if parsed.scheme == "https" else 80))
    try:
        with socket.create_connection((host, port), timeout=max(0.1, float(timeout_sec))):
            pass
    except OSError as exc:
        raise ConnectionError(f"Burp MCP is not reachable at {normalized}") from exc
    return normalized


def _install_captured_session(
    orchestrator: SAGECoreOrchestrator,
    captured_session: CapturedBrowserSession | None,
) -> list[dict]:
    if captured_session is None:
        return []
    runtime = orchestrator.runtime
    runtime.configure_browser_session(
        target=captured_session.target_origin,
        storage_state=captured_session.storage_state,
        session_storage=captured_session.session_storage,
        cookies=captured_session.http_cookies,
        headers=captured_session.http_headers,
        authenticated_origin=captured_session.target_origin,
        identity_name=captured_session.identity_name,
        make_default=True,
        browser_channel=captured_session.browser_channel,
    )
    for request_template in captured_session.request_templates:
        runtime.configure_request_template(request_template)
    return [captured_session.identity_config()]


def _run_scan(
    target: str,
    target_kind: str,
    use_mcp_audit: bool = False,
    instruction: str = "",
    context_root: str = "",
    dynamic_instruction_provider: Callable[[], str] | None = None,
    captured_session: CapturedBrowserSession | None = None,
    burp_enabled: bool = False,
    burp_mcp_url: str = "http://127.0.0.1:9876",
) -> dict[str, str]:
    if target_kind == "file":
        return _write_local_file_artifacts(target)
    if target_kind == "web" and use_mcp_audit:
        runner = MCPAuditRunner(profile=_profile_for_scan(target_kind, instruction, context_root))
        audit_result = runner.run(target=target, instruction=instruction or "mcp audit from tui")
        judge = VerificationJudge()
        judge.budget = getattr(runner, "llm_usage_budget", None)
        verification = judge.evaluate(
            target=target,
            profile=_profile_for_scan(target_kind, instruction, context_root),
            report_md=audit_result.get("report_md", ""),
            evidence=runner.evidence,
            kg=runner.kg,
        )
        verification_paths = VerificationJudge.write_outputs_to_dir(
            target=target,
            result=verification,
            out_dir=Path(audit_result.get("output_dir", "")),
        )
        latest_files = [
            "mcp_audit.md",
            "mcp_evidence.json",
            "runlog.json",
            "runlog.summary.md",
            "snapshot.json",
            "metrics.json",
        ]
        for path_str in verification_paths.values():
            src = Path(path_str)
            if src.exists():
                latest_files.append(src.name)
        MCPAuditRunner.sync_latest_artifacts(
            target_root=Path(audit_result.get("target_root", ".")),
            out_dir=Path(audit_result.get("output_dir", ".")),
            file_names=latest_files,
        )
        return {
            "report_md": audit_result.get("report_md_path", ""),
            "runlog": audit_result.get("runlog_path", ""),
            "snapshot": audit_result.get("snapshot_path", ""),
            "verification_json": verification_paths["json"],
            "verification_md": verification_paths["markdown"],
        }

    profile = _profile_for_scan(target_kind, instruction, context_root)
    orchestrator = SAGECoreOrchestrator(profile=profile)
    context_result: dict[str, str] | None = None
    if target_kind == "web" and context_root:
        context_orchestrator = SAGECoreOrchestrator(profile=profile)
        context_instruction = (
            f"Use this repository as local source context for target {target}. "
            "Validate likely vulnerabilities with concrete execution, create helper scripts if needed, "
            "and if a likely flag or challenge secret is discovered, prioritize extracting it with proof. "
            f"{instruction}".strip()
        )
        context_result = context_orchestrator.run(
            target=context_root,
            force=False,
            resume=False,
            scenario="repo_audit",
            scope_allowlist=[],
            scan_mode="balanced",
            instruction=context_instruction,
            dynamic_instruction_provider=dynamic_instruction_provider,
            verification_enabled=False,
        )
        for item in context_orchestrator.evidence.to_list():
            orchestrator.evidence.items.append(item)
            orchestrator.kg.apply_evidence(item)
        orchestrator.evidence.claims.extend(context_orchestrator.evidence.claims_list())
    context_hypothesis = ""
    if target_kind == "web" and context_root:
        context_hypothesis = _context_hypothesis_instruction(orchestrator.kg, orchestrator.evidence)
    scenario = _scenario_for_target_kind(target_kind)
    scope_allowlist = _scope_allowlist_for_scan(target=target, target_kind=target_kind, profile=profile)
    identities: list[dict] = []
    try:
        identities = _install_captured_session(orchestrator, captured_session)
        run_result = orchestrator.run(
            target=target,
            force=False,
            resume=False,
            scenario=scenario,
            scope_allowlist=scope_allowlist,
            scan_mode="balanced",
            instruction=(
                (
                    "Use any local context already collected to move beyond reconnaissance into executable validation. "
                    "Create and run small helper scripts under the artifact root when that is the shortest path to a PoC. "
                    "If you see evidence of a likely flag, challenge secret, or recoverable credential, switch the goal to extracting it with proof. "
                    + (context_hypothesis + " " if context_hypothesis else "")
                )
                if target_kind == "web" and context_root
                else ""
            )
            + instruction,
            dynamic_instruction_provider=dynamic_instruction_provider,
            identities=identities,
            burp_enabled=bool(burp_enabled),
            burp_approved=bool(burp_enabled),
            burp_mcp_url=str(burp_mcp_url or "http://127.0.0.1:9876"),
        )
    finally:
        if captured_session is not None:
            orchestrator.runtime.clear_sensitive_state()
    if target_kind == "web" and context_root and context_result is not None:

        web_runlog = _load_json(Path(run_result.get("runlog_path", "")), [])
        context_runlog = _load_json(Path(context_result.get("runlog_path", "")), [])
        combined_runlog = list(web_runlog) + list(context_runlog)
        combined_target = f"{target} [context: {context_root}]"
        candidate_queue = CandidateQueue.from_evidence(target=combined_target, evidence=orchestrator.evidence)
        report_md = build_markdown_report(
            target=combined_target,
            kg=orchestrator.kg,
            evidence=orchestrator.evidence,
            candidates=candidate_queue.to_dict().get("candidates", []),
        )
        report_html = build_html_report(
            target=combined_target,
            kg=orchestrator.kg,
            evidence=orchestrator.evidence,
            candidates=candidate_queue.to_dict().get("candidates", []),
            report_md=report_md,
        )
        out_dir = Path(run_result.get("output_dir", ""))
        target_root = Path(run_result.get("target_root", ""))
        snapshot_payload = {
            "status": "completed",
            "remaining_plan": [],
            "run_logs": combined_runlog,
            "kg": orchestrator.kg.to_dict(),
            "evidence": orchestrator.evidence.to_list(),
            "claims": orchestrator.evidence.claims_list(),
            "planner_retry_count": {},
            "tool_health": _aggregate_tool_health(combined_runlog),
            "context_root": context_root,
        }
        write_text(str(out_dir / "report.md"), report_md)
        write_text(str(out_dir / "report.html"), report_html)
        write_text(str(out_dir / "runlog.json"), json.dumps(combined_runlog, ensure_ascii=True))
        write_text(str(out_dir / "runlog.summary.md"), SAGECoreOrchestrator._summarize_run_logs(combined_runlog))
        write_text(str(out_dir / "snapshot.json"), json.dumps(snapshot_payload, ensure_ascii=True))
        SAGECoreOrchestrator._sync_latest_dir(
            target_root=target_root,
            out_dir=out_dir,
            file_names=["report.md", "report.html", "runlog.json", "runlog.summary.md", "snapshot.json"],
        )
        run_result["report_md"] = report_md
        run_result["report_html"] = report_html

    verification = run_result.get("verification", {}) or {}
    if not verification:
        verification = VerificationJudge().evaluate(
            target=target,
            profile=profile,
            report_md=run_result.get("report_md", ""),
            evidence=orchestrator.evidence,
            kg=orchestrator.kg,
        )
    verification_paths = VerificationJudge.write_outputs_to_dir(
        target=target,
        result=verification,
        out_dir=Path(run_result.get("output_dir", "")),
    )
    verification_files = [
        Path(path_str).name
        for path_str in verification_paths.values()
        if path_str and Path(path_str).is_file()
    ]
    if verification_files:
        SAGECoreOrchestrator._sync_latest_dir(
            target_root=Path(run_result.get("target_root", "")),
            out_dir=Path(run_result.get("output_dir", "")),
            file_names=verification_files,
        )
    return {
        "report_md": run_result.get("report_md_path", ""),
        "report_html": run_result.get("report_html_path", ""),
        "runlog": run_result.get("runlog_path", ""),
        "snapshot": run_result.get("snapshot_path", ""),
    }


def _get_chat_client(state: dict) -> LLMClient:
    client = state.get("chat_client")
    if client is None:
        client = LLMClient.from_env("SAGE_CHAT_LLM")
        state["chat_client"] = client
    return client


def run_tui(target: str = "") -> None:
    def _draw(stdscr):
        curses.curs_set(1)
        stdscr.timeout(250)
        stdscr.keypad(True)
        if curses.has_colors():
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_GREEN, -1)

        state = {
            "input": target,
            "context_input": "",
            "command_input": "",
            "description_input": "",
            "chat_input": "",
            "chat_history": [],
            "chat_scroll": 0,
            "active_target": "",
            "active_context": "",
            "message": "Enter a local file path, local repository path, or an http/https target, then press Enter.",
            "scan_message": "",
            "focus": "target",
            "running": False,
            "run_started_at": None,
            "chat_running": False,
            "chat_client": None,
            "worker": None,
            "login_session": None,
            "burp_enabled": False,
            "burp_mcp_url": os.environ.get("SAGE_BURP_MCP_URL", "http://127.0.0.1:9876"),
        }

        if target.strip():
            try:
                _, normalized = _classify_target(target)
                state["input"] = normalized
                state["active_target"] = normalized
                state["message"] = "Loaded target artifacts."
                state["scan_message"] = "Loaded target artifacts."
            except ValueError:
                state["message"] = "Initial target is invalid. Edit the input and press Enter."
                state["scan_message"] = ""

        def _start_scan() -> None:
            if state["running"]:
                state["message"] = "A scan is already running."
                return
            try:
                target_kind, normalized_target = _classify_target(state["input"])
            except ValueError as exc:
                state["message"] = str(exc)
                return
            try:
                normalized_context = _normalize_context_target(state["context_input"])
            except ValueError as exc:
                state["message"] = str(exc)
                return

            use_mcp_audit = _should_use_mcp_audit(normalized_target, target_kind)
            captured_session = state["login_session"]
            burp_enabled = bool(state["burp_enabled"])
            burp_mcp_url = str(state["burp_mcp_url"])
            if captured_session is not None:
                login_host = urlparse(captured_session.target_origin).hostname
                target_host = urlparse(normalized_target).hostname
                if target_kind != "web" or login_host != target_host:
                    state["message"] = "Captured login belongs to a different target; press F2 to log in again."
                    return

            state["input"] = normalized_target
            state["active_target"] = normalized_target
            state["active_context"] = normalized_context
            state["running"] = True
            state["run_started_at"] = time.time()
            scenario = _scenario_for_target_kind(target_kind)
            mode_label = "mcp-audit" if use_mcp_audit else scenario
            state["scan_message"] = f"Scanning {normalized_target} ({mode_label}) ..."
            state["message"] = state["scan_message"]
            instruction = _compose_operator_instruction(
                state["command_input"],
                state["description_input"],
                state["chat_history"],
            )

            def _live_instruction() -> str:
                return _compose_operator_instruction(
                    state["command_input"],
                    state["description_input"],
                    state["chat_history"],
                )

            def _worker():
                try:
                    previous_disable = logging.root.manager.disable
                    logging.disable(logging.CRITICAL)
                    try:
                        _run_scan(
                            target=normalized_target,
                            target_kind=target_kind,
                            use_mcp_audit=use_mcp_audit,
                            instruction=instruction,
                            context_root=normalized_context,
                            dynamic_instruction_provider=_live_instruction,
                            captured_session=captured_session,
                            burp_enabled=burp_enabled,
                            burp_mcp_url=burp_mcp_url,
                        )
                    finally:
                        logging.disable(previous_disable)
                    state["scan_message"] = f"Completed: {normalized_target}"
                    state["message"] = state["scan_message"]
                except Exception as exc:
                    state["scan_message"] = f"Scan failed: {exc}"
                    state["message"] = state["scan_message"]
                finally:
                    state["running"] = False
                    state["run_started_at"] = None
                    state["login_session"] = None
                    state["burp_enabled"] = False

            worker = threading.Thread(target=_worker, daemon=True)
            state["worker"] = worker
            worker.start()

        def _capture_login() -> None:
            if state["running"]:
                state["message"] = "Wait for the active scan to finish before logging in."
                return
            try:
                target_kind, normalized_target = _classify_target(state["input"])
            except ValueError as exc:
                state["message"] = str(exc)
                return
            if target_kind != "web":
                state["message"] = "Interactive login requires an http/https target."
                return

            state["input"] = normalized_target
            state["message"] = "Opening Chromium for interactive login ..."
            stdscr.addnstr(6, 0, state["message"], max(1, stdscr.getmaxyx()[1] - 1))
            stdscr.refresh()
            curses.def_prog_mode()
            curses.endwin()
            try:
                captured = _capture_tui_login(normalized_target)
            except Exception as exc:
                state["login_session"] = None
                state["message"] = f"Login failed: {exc}"
            else:
                state["login_session"] = captured
                metadata = captured.safe_metadata()
                state["message"] = (
                    "Login ready for one scan: "
                    f"{metadata.get('cookie_count', 0)} cookie(s), "
                    f"{metadata.get('browser_request_templates', 0)} request template(s)."
                )
            finally:
                curses.reset_prog_mode()
                stdscr.keypad(True)
                curses.curs_set(1)
                stdscr.refresh()

        def _toggle_burp() -> None:
            if state["running"]:
                state["message"] = "Wait for the active scan to finish before changing Burp MCP."
                return
            if state["burp_enabled"]:
                state["burp_enabled"] = False
                state["message"] = "Burp MCP disabled."
                return
            try:
                state["burp_mcp_url"] = _check_burp_endpoint(state["burp_mcp_url"])
            except (ConnectionError, ValueError) as exc:
                state["burp_enabled"] = False
                state["message"] = str(exc)
                return
            state["burp_enabled"] = True
            state["message"] = f"Burp MCP ready for one scan: {state['burp_mcp_url']}"

        def _submit_chat() -> None:
            prompt = state["chat_input"].strip()
            if not prompt:
                state["message"] = "Chat input is empty."
                return
            if state["chat_running"]:
                state["message"] = "A chat request is already running."
                return
            state["chat_running"] = True
            state["chat_history"].append({"role": "user", "content": prompt})
            state["chat_input"] = ""
            state["message"] = "Sending chat to LLM ..."

            target_context = state["active_target"] or "no target selected"
            artifacts = _load_artifacts(
                state["active_target"],
                min_mtime=state["run_started_at"] if state["running"] else None,
            ) if state["active_target"] else {
                "summary": "",
                "runlog": [],
                "snapshot": {},
                "verification": {},
            }
            if state["active_context"]:
                artifacts = _merge_artifacts(
                    artifacts,
                    _load_artifacts(
                        state["active_context"],
                        min_mtime=state["run_started_at"] if state["running"] else None,
                    ),
                )

            def _worker():
                try:
                    client = _get_chat_client(state)
                    reply = client.generate_text(
                        system_prompt=(
                            "You are the interactive assistant inside the SAGE TUI. "
                            + UNTRUSTED_DATA_SYSTEM_RULES
                            + "Help the user inspect scan results and suggest next steps. "
                            "Be concise and practical. "
                            "If the user writes in Korean, answer in Korean. "
                            "If the user writes in English, answer in English. "
                            "Only use the runlog, snapshot, verification, and summary provided in the prompt. "
                            "Do not mention tools, findings, failures, or steps that are not explicitly present there. "
                            "If the scan is still running, say that you are answering from partial results. "
                            "If data is missing, say it is not available yet instead of guessing."
                        ),
                        user_prompt=dumps_safe_json(
                            {
                                "target": target_context,
                                "scan_status": artifacts.get("snapshot", {}).get("status", "idle"),
                                "verification": artifacts.get("verification", {}),
                                "recent_runlog": artifacts.get("runlog", [])[-10:],
                                "summary": artifacts.get("summary", "")[:2000],
                                "available_tools_in_runlog": [item.get("tool") for item in artifacts.get("runlog", [])[-10:]],
                                "preferred_language": "ko" if _contains_hangul(prompt) else "en",
                                "operator_description": state["description_input"],
                                "operator_objective": state["command_input"],
                                "question": prompt,
                            },
                            ensure_ascii=True,
                        ),
                    )
                    state["chat_history"].append({"role": "assistant", "content": reply})
                    state["chat_scroll"] = 10**9
                    state["message"] = f"{state['scan_message'] or 'No active scan.'} | LLM reply received."
                except LLMClientError as exc:
                    state["chat_history"].append({"role": "assistant", "content": f"LLM unavailable: {exc}"})
                    state["chat_scroll"] = 10**9
                    state["message"] = f"{state['scan_message'] or 'No active scan.'} | LLM chat failed."
                finally:
                    state["chat_running"] = False

            worker = threading.Thread(target=_worker, daemon=True)
            state["worker"] = worker
            worker.start()

        while True:
            artifacts = _load_artifacts(
                state["active_target"],
                min_mtime=state["run_started_at"] if state["running"] else None,
            ) if state["active_target"] else {
                "summary": "No target selected yet.",
                "runlog": [],
                "snapshot": {},
                "verification": {},
            }
            if state["active_context"]:
                artifacts = _merge_artifacts(
                    artifacts,
                    _load_artifacts(
                        state["active_context"],
                        min_mtime=state["run_started_at"] if state["running"] else None,
                    ),
                )
            summary = artifacts["summary"]
            runlog = artifacts["runlog"]
            snapshot = artifacts["snapshot"]
            verification = artifacts["verification"]
            artifact_mode = artifacts.get("artifact_mode", "default")
            snapshot, verification = _effective_runtime_artifacts(snapshot, verification, state["running"])
            nodes, edges = _load_snapshot_graph(snapshot)

            stdscr.erase()
            h, w = stdscr.getmaxyx()
            title = "SAGE TUI | Enter:run F2:login F3:burp Tab:focus j/k:chat-scroll q:quit@command Ctrl+R/F5:refresh"
            stdscr.addnstr(0, 0, title, max(1, w - 1), curses.A_BOLD)

            input_label = "Target> "
            input_width = max(1, w - len(input_label) - 1)
            input_attr = curses.A_BOLD | (curses.A_REVERSE if state["focus"] == "target" else 0)
            stdscr.addnstr(1, 0, input_label, len(input_label), input_attr)
            target_visible = _tail_display_width(state["input"], input_width)
            _render_input_value(stdscr, 1, len(input_label), state["input"], input_width)
            context_label = "Context> "
            context_width = max(1, w - len(context_label) - 1)
            context_attr = curses.A_BOLD | (curses.A_REVERSE if state["focus"] == "context" else 0)
            stdscr.addnstr(2, 0, context_label, len(context_label), context_attr)
            context_visible = _tail_display_width(state["context_input"], context_width)
            _render_input_value(stdscr, 2, len(context_label), state["context_input"], context_width)
            command_label = "Command> "
            command_attr = curses.A_BOLD | (curses.A_REVERSE if state["focus"] == "command" else 0)
            stdscr.addnstr(3, 0, command_label, len(command_label), command_attr)
            command_width = max(1, w - len(command_label) - 1)
            command_visible = _tail_display_width(state["command_input"], command_width)
            _render_input_value(stdscr, 3, len(command_label), state["command_input"], command_width)
            description_label = "Description> "
            description_attr = curses.A_BOLD | (curses.A_REVERSE if state["focus"] == "description" else 0)
            stdscr.addnstr(4, 0, description_label, len(description_label), description_attr)
            description_width = max(1, w - len(description_label) - 1)
            description_visible = _tail_display_width(state["description_input"], description_width)
            _render_input_value(stdscr, 4, len(description_label), state["description_input"], description_width)
            chat_label = "Chat> "
            chat_attr = curses.A_BOLD | (curses.A_REVERSE if state["focus"] == "chat" else 0)
            stdscr.addnstr(5, 0, chat_label, len(chat_label), chat_attr)
            chat_width = max(1, w - len(chat_label) - 1)
            chat_visible = _tail_display_width(state["chat_input"], chat_width)
            _render_input_value(stdscr, 5, len(chat_label), state["chat_input"], chat_width)

            status_line = state["message"]
            if state["running"]:
                status_line = f"{status_line} [running]"
            if state["chat_running"]:
                status_line = f"{status_line} [chat]"
            if state["login_session"] is not None:
                status_line = f"{status_line} [authenticated: one scan]"
            if state["burp_enabled"]:
                status_line = f"{status_line} [burp: ready for one scan]"
            if state["focus"] == "target":
                cursor_x = min(w - 1, len(input_label) + _display_width(target_visible))
                cursor_y = 1
            elif state["focus"] == "context":
                cursor_x = min(w - 1, len(context_label) + _display_width(context_visible))
                cursor_y = 2
            elif state["focus"] == "command":
                cursor_x = min(w - 1, len(command_label) + _display_width(command_visible))
                cursor_y = 3
            elif state["focus"] == "description":
                cursor_x = min(w - 1, len(description_label) + _display_width(description_visible))
                cursor_y = 4
            else:
                cursor_x = min(w - 1, len(chat_label) + _display_width(chat_visible))
                cursor_y = 5
            stdscr.move(cursor_y, cursor_x)
            stdscr.addnstr(6, 0, status_line, max(1, w - 1))

            if h < 19 or w < 60:
                stdscr.addnstr(8, 0, "Resize terminal to at least 60x19.", max(1, w - 1))
                stdscr.refresh()
                key = stdscr.getch()
                if state["focus"] == "command" and key in (ord("q"), ord("Q")):
                    break
                continue

            left_w = max(28, w // 2)
            right_w = w - left_w
            top_h = max(6, (h - 7) // 3)
            middle_h = max(5, (h - 7) // 3)
            bottom_h = h - 7 - top_h - middle_h
            bottom_left_w = max(28, w // 2)
            bottom_right_w = w - bottom_left_w

            _render_box(
                stdscr, 7, 0, top_h, left_w, "Status",
                _status_lines(snapshot, runlog, verification, artifact_mode, left_w - 2, top_h - 2),
            )
            _render_box(
                stdscr, 7, left_w, top_h, right_w, _live_summary_title(snapshot, verification),
                _verification_lines(verification, summary, right_w - 2, top_h - 2),
            )
            _render_box(
                stdscr, 7 + top_h, 0, middle_h, left_w, "Timeline",
                _timeline_lines(runlog, left_w - 2, middle_h - 2),
            )
            _render_box(
                stdscr, 7 + top_h, left_w, middle_h, right_w, "Findings",
                _finding_lines(nodes, right_w - 2, middle_h - 2),
            )
            _render_box(
                stdscr, 7 + top_h + middle_h, 0, bottom_h, bottom_left_w, "Planner Trace",
                _planner_lines(snapshot, runlog, bottom_left_w - 2, bottom_h - 2),
            )
            _render_chat_box(
                stdscr, 7 + top_h + middle_h, bottom_left_w, bottom_h, bottom_right_w, "LLM Chat",
                _chat_lines(
                    state["chat_history"],
                    bottom_right_w - 2,
                    bottom_h - 2,
                    _clamp_chat_scroll(
                        state["chat_history"],
                        bottom_right_w - 2,
                        bottom_h - 2,
                        state["chat_scroll"],
                    ),
                ),
            )

            stdscr.refresh()
            try:
                key = stdscr.get_wch()
            except curses.error:
                continue
            except KeyboardInterrupt:
                break
            if key == curses.KEY_RESIZE:
                continue
            if state["focus"] == "command" and key in ("q", "Q"):
                break
            if _is_refresh_key(key):
                continue
            if key == curses.KEY_F2:
                _capture_login()
                continue
            if key == curses.KEY_F3:
                _toggle_burp()
                continue
            if key == "\t":
                state["focus"] = _next_focus(state["focus"])
                continue
            if key in ("j", "J") and state["focus"] == "chat" and not state["chat_input"]:
                state["chat_scroll"] = _clamp_chat_scroll(
                    state["chat_history"],
                    bottom_right_w - 2,
                    bottom_h - 2,
                    state["chat_scroll"] + 1,
                )
                continue
            if key in ("k", "K") and state["focus"] == "chat" and not state["chat_input"]:
                state["chat_scroll"] = _clamp_chat_scroll(
                    state["chat_history"],
                    bottom_right_w - 2,
                    bottom_h - 2,
                    state["chat_scroll"] - 1,
                )
                continue
            if key == curses.KEY_NPAGE and state["focus"] == "chat" and not state["chat_input"]:
                state["chat_scroll"] = _clamp_chat_scroll(
                    state["chat_history"],
                    bottom_right_w - 2,
                    bottom_h - 2,
                    state["chat_scroll"] + max(1, (bottom_h - 2) // 2),
                )
                continue
            if key == curses.KEY_PPAGE and state["focus"] == "chat" and not state["chat_input"]:
                state["chat_scroll"] = _clamp_chat_scroll(
                    state["chat_history"],
                    bottom_right_w - 2,
                    bottom_h - 2,
                    state["chat_scroll"] - max(1, (bottom_h - 2) // 2),
                )
                continue
            if key in ("\n", curses.KEY_ENTER):
                if state["focus"] in {"target", "context", "command", "description"}:
                    _start_scan()
                else:
                    _submit_chat()
                continue
            if key in (curses.KEY_BACKSPACE, "\b", "\x7f"):
                field = (
                    "input" if state["focus"] == "target"
                    else "context_input" if state["focus"] == "context"
                    else "command_input" if state["focus"] == "command"
                    else "description_input" if state["focus"] == "description"
                    else "chat_input"
                )
                state[field] = state[field][:-1]
                continue
            field = (
                "input" if state["focus"] == "target"
                else "context_input" if state["focus"] == "context"
                else "command_input" if state["focus"] == "command"
                else "description_input" if state["focus"] == "description"
                else "chat_input"
            )
            state[field] = _append_input(state[field], key)

    try:
        curses.wrapper(_draw)
    except KeyboardInterrupt:
        return None
