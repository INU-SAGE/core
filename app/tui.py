from __future__ import annotations

import curses
import json
import locale
import logging
from pathlib import Path
import textwrap
import threading
import unicodedata
from urllib.parse import urlparse

from sage.core.mcp_audit import MCPAuditRunner
from sage.core.orchestrator import SAGECoreOrchestrator
from sage.core.verifier import VerificationJudge
from sage.execution.browser_runner import BrowserRunner
from sage.llm.client import LLMClient
from sage.llm.client import LLMClientError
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


def _load_artifacts(target: str) -> dict:
    out_dir, artifact_mode = _select_artifact_dir(target)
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
    lines = [
        f"status: {status}",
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
    for bucket in ["repo", "language", "risky", "symbol", "code", "service", "endpoint", "parameter", "form", "auth", "api", "control", "reflection", "vuln", "capability", "exposure", "other"]:
        values = grouped[bucket]
        if not values:
            continue
        lines.append(f"[{bucket}]")
        if bucket == "code":
            lines.extend(values[:2])
        elif bucket == "risky":
            lines.extend(values[:5])
        elif bucket in {"endpoint", "parameter", "form", "auth", "api", "control", "reflection"}:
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
    kg.apply_observations(observations)
    evidence_item = evidence.add(step, result, observations)
    claims = SAGECoreOrchestrator._build_claims(step, evidence_item["evidence_id"], observations)
    evidence.add_claims(claims)

    target_root = _target_root_dir(target)
    target_root.mkdir(parents=True, exist_ok=True)
    out_dir = SAGECoreOrchestrator._next_run_dir(target_root)
    out_dir.mkdir(parents=True, exist_ok=True)
    report_md = build_markdown_report(target=target, kg=kg, evidence=evidence)
    report_html = build_html_report(target=target, kg=kg, evidence=evidence)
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


def _run_scan(target: str, target_kind: str, use_mcp_audit: bool = False) -> dict[str, str]:
    if target_kind == "file":
        return _write_local_file_artifacts(target)
    if target_kind == "web" and use_mcp_audit:
        runner = MCPAuditRunner(profile="safe")
        audit_result = runner.run(target=target, instruction="mcp audit from tui")
        verification = VerificationJudge().evaluate(
            target=target,
            profile="safe",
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

    orchestrator = SAGECoreOrchestrator(profile="safe")
    scenario = _scenario_for_target_kind(target_kind)
    run_result = orchestrator.run(
        target=target,
        force=False,
        resume=False,
        scenario=scenario,
        scope_allowlist=[],
        scan_mode="balanced",
        instruction="",
    )
    verification = VerificationJudge().evaluate(
        target=target,
        profile="safe",
        report_md=run_result.get("report_md", ""),
        evidence=orchestrator.evidence,
        kg=orchestrator.kg,
    )
    verification_paths = VerificationJudge.write_outputs_to_dir(
        target=target,
        result=verification,
        out_dir=Path(run_result.get("output_dir", "")),
    )
    latest_dir = Path(run_result.get("target_root", "")) / "latest"
    for path_str in verification_paths.values():
        src = Path(path_str)
        if src.exists():
            write_text(str(latest_dir / src.name), read_text(str(src)))
    return {
        "report_md": run_result.get("report_md_path", ""),
        "report_html": run_result.get("report_html_path", ""),
        "runlog": run_result.get("runlog_path", ""),
        "snapshot": run_result.get("snapshot_path", ""),
    }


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
            "chat_input": "",
            "chat_history": [],
            "chat_scroll": 0,
            "active_target": "",
            "message": "Enter a local file path, local repository path, or an http/https target, then press Enter.",
            "scan_message": "",
            "focus": "target",
            "running": False,
            "chat_running": False,
            "worker": None,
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

            use_mcp_audit = _should_use_mcp_audit(normalized_target, target_kind)

            state["input"] = normalized_target
            state["active_target"] = normalized_target
            state["running"] = True
            scenario = _scenario_for_target_kind(target_kind)
            mode_label = "mcp-audit" if use_mcp_audit else scenario
            state["scan_message"] = f"Scanning {normalized_target} ({mode_label}) ..."
            state["message"] = state["scan_message"]

            def _worker():
                try:
                    previous_disable = logging.root.manager.disable
                    logging.disable(logging.CRITICAL)
                    try:
                        _run_scan(target=normalized_target, target_kind=target_kind, use_mcp_audit=use_mcp_audit)
                    finally:
                        logging.disable(previous_disable)
                    state["scan_message"] = f"Completed: {normalized_target}"
                    state["message"] = state["scan_message"]
                except Exception as exc:
                    state["scan_message"] = f"Scan failed: {exc}"
                    state["message"] = state["scan_message"]
                finally:
                    state["running"] = False

            worker = threading.Thread(target=_worker, daemon=True)
            state["worker"] = worker
            worker.start()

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
            artifacts = _load_artifacts(state["active_target"]) if state["active_target"] else {
                "summary": "",
                "runlog": [],
                "snapshot": {},
                "verification": {},
            }

            def _worker():
                try:
                    client = LLMClient.from_env("SAGE_CHAT_LLM")
                    reply = client.generate_text(
                        system_prompt=(
                            "You are the interactive assistant inside the SAGE TUI. "
                            "Help the user inspect scan results and suggest next steps. "
                            "Be concise and practical. "
                            "If the user writes in Korean, answer in Korean. "
                            "If the user writes in English, answer in English. "
                            "Only use the runlog, snapshot, verification, and summary provided in the prompt. "
                            "Do not mention tools, findings, failures, or steps that are not explicitly present there. "
                            "If the scan is still running, say that you are answering from partial results. "
                            "If data is missing, say it is not available yet instead of guessing."
                        ),
                        user_prompt=json.dumps(
                            {
                                "target": target_context,
                                "scan_status": artifacts.get("snapshot", {}).get("status", "idle"),
                                "verification": artifacts.get("verification", {}),
                                "recent_runlog": artifacts.get("runlog", [])[-10:],
                                "summary": artifacts.get("summary", "")[:2000],
                                "available_tools_in_runlog": [item.get("tool") for item in artifacts.get("runlog", [])[-10:]],
                                "preferred_language": "ko" if _contains_hangul(prompt) else "en",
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
            artifacts = _load_artifacts(state["active_target"]) if state["active_target"] else {
                "summary": "No target selected yet.",
                "runlog": [],
                "snapshot": {},
                "verification": {},
            }
            summary = artifacts["summary"]
            runlog = artifacts["runlog"]
            snapshot = artifacts["snapshot"]
            verification = artifacts["verification"]
            artifact_mode = artifacts.get("artifact_mode", "default")
            if snapshot.get("status") == "running":
                verification = {}
            nodes, edges = _load_snapshot_graph(snapshot)

            stdscr.erase()
            h, w = stdscr.getmaxyx()
            title = "SAGE TUI | Enter:run/send Tab:focus j/k:chat-scroll q:quit r:refresh"
            stdscr.addnstr(0, 0, title, max(1, w - 1), curses.A_BOLD)

            input_label = "Target> "
            input_width = max(1, w - len(input_label) - 1)
            input_attr = curses.A_BOLD | (curses.A_REVERSE if state["focus"] == "target" else 0)
            stdscr.addnstr(1, 0, input_label, len(input_label), input_attr)
            stdscr.addnstr(1, len(input_label), state["input"], input_width)
            chat_label = "Chat> "
            chat_attr = curses.A_BOLD | (curses.A_REVERSE if state["focus"] == "chat" else 0)
            stdscr.addnstr(2, 0, chat_label, len(chat_label), chat_attr)
            stdscr.addnstr(2, len(chat_label), state["chat_input"], max(1, w - len(chat_label) - 1))

            status_line = state["message"]
            if state["running"]:
                status_line = f"{status_line} [running]"
            if state["chat_running"]:
                status_line = f"{status_line} [chat]"
            if state["focus"] == "target":
                cursor_x = min(w - 1, len(input_label) + len(state["input"]))
                cursor_y = 1
            else:
                cursor_x = min(w - 1, len(chat_label) + len(state["chat_input"]))
                cursor_y = 2
            stdscr.move(cursor_y, cursor_x)
            stdscr.addnstr(3, 0, status_line, max(1, w - 1))

            if h < 16 or w < 60:
                stdscr.addnstr(5, 0, "Resize terminal to at least 60x16.", max(1, w - 1))
                stdscr.refresh()
                key = stdscr.getch()
                if key in (ord("q"), ord("Q")):
                    break
                continue

            left_w = max(28, w // 2)
            right_w = w - left_w
            top_h = max(6, (h - 4) // 3)
            middle_h = max(5, (h - 4) // 3)
            bottom_h = h - 4 - top_h - middle_h
            bottom_left_w = max(28, w // 2)
            bottom_right_w = w - bottom_left_w

            _render_box(
                stdscr, 4, 0, top_h, left_w, "Status",
                _status_lines(snapshot, runlog, verification, artifact_mode, left_w - 2, top_h - 2),
            )
            _render_box(
                stdscr, 4, left_w, top_h, right_w, _live_summary_title(snapshot, verification),
                _verification_lines(verification, summary, right_w - 2, top_h - 2),
            )
            _render_box(
                stdscr, 4 + top_h, 0, middle_h, left_w, "Timeline",
                _timeline_lines(runlog, left_w - 2, middle_h - 2),
            )
            _render_box(
                stdscr, 4 + top_h, left_w, middle_h, right_w, "Findings",
                _finding_lines(nodes, right_w - 2, middle_h - 2),
            )
            _render_box(
                stdscr, 4 + top_h + middle_h, 0, bottom_h, bottom_left_w, "Planner Trace",
                _planner_lines(snapshot, runlog, bottom_left_w - 2, bottom_h - 2),
            )
            _render_chat_box(
                stdscr, 4 + top_h + middle_h, bottom_left_w, bottom_h, bottom_right_w, "LLM Chat",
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
            if key in ("q", "Q"):
                break
            if key in ("r", "R"):
                continue
            if key == "\t":
                state["focus"] = "chat" if state["focus"] == "target" else "target"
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
                if state["focus"] == "target":
                    _start_scan()
                else:
                    _submit_chat()
                continue
            if key in (curses.KEY_BACKSPACE, "\b", "\x7f"):
                field = "input" if state["focus"] == "target" else "chat_input"
                state[field] = state[field][:-1]
                continue
            field = "input" if state["focus"] == "target" else "chat_input"
            state[field] = _append_input(state[field], key)

    try:
        curses.wrapper(_draw)
    except KeyboardInterrupt:
        return None
