from __future__ import annotations

import curses
import json
from pathlib import Path
from urllib.parse import urlparse

from sage.utils.io import read_text


def _safe_target(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"http://{target}")
    host = parsed.hostname or target
    return host.replace("://", "_").replace("/", "_").replace(":", "_")


def _load_artifacts(target: str) -> tuple[str, list[dict]]:
    root = Path(__file__).resolve().parents[1]
    out_dir = root / "artifacts" / _safe_target(target)
    summary_path = out_dir / "runlog.summary.md"
    runlog_path = out_dir / "runlog.json"
    summary = summary_path.read_text(encoding="utf-8") if summary_path.exists() else "No runlog summary found. Run `sage run <target>` first."
    runlog = json.loads(read_text(str(runlog_path))) if runlog_path.exists() else []
    return summary, runlog


def _load_snapshot_graph(target: str) -> tuple[dict, list]:
    root = Path(__file__).resolve().parents[1]
    out_dir = root / "artifacts" / _safe_target(target)
    snapshot_path = out_dir / "snapshot.json"
    if not snapshot_path.exists():
        return {}, []
    data = json.loads(read_text(str(snapshot_path)))
    kg = data.get("kg", {})
    return kg.get("nodes", {}) or {}, kg.get("edges", []) or []


def _render_ascii_graph(nodes: dict, edges: list, max_lines: int) -> list[str]:
    lines: list[str] = ["[KG Graph]"]
    node_keys = list(nodes.keys())
    if not node_keys:
        lines.append("no graph data yet")
        return lines[:max_lines]

    if edges:
        for edge in edges[: max(1, max_lines - 1)]:
            src = edge.get("from", "?")
            rel = edge.get("relation", "->")
            dst = edge.get("to", "?")
            lines.append(f"{src} -[{rel}]-> {dst}")
    else:
        lines.append("edges: none (showing nodes)")
        for key in node_keys[: max(1, max_lines - 2)]:
            conf = nodes.get(key, {}).get("confidence", 0)
            lines.append(f"* {key} (c={conf})")
    return lines[:max_lines]


def run_tui(target: str = "localhost") -> None:
    summary, runlog = _load_artifacts(target)
    nodes, edges = _load_snapshot_graph(target)

    def _draw(stdscr):
        curses.curs_set(0)
        stdscr.nodelay(False)
        stdscr.clear()
        h, w = stdscr.getmaxyx()
        title = f"SAGE TUI - target: {target}"
        stdscr.addstr(0, 0, title[: w - 1], curses.A_BOLD)
        stdscr.addstr(1, 0, "-" * min(w - 1, len(title)))
        split = max(28, w // 2)
        lines = summary.splitlines()
        y = 3
        for line in lines[: max(1, h - 8)]:
            stdscr.addstr(y, 0, line[: split - 1])
            y += 1

        graph_lines = _render_ascii_graph(nodes, edges, max_lines=max(1, h - 8))
        y2 = 3
        stdscr.addstr(2, split, "Graph", curses.A_BOLD)
        for line in graph_lines:
            stdscr.addstr(y2, split, line[: max(1, w - split - 1)])
            y2 += 1

        stdscr.addstr(max(3, h - 4), 0, f"Recent steps: {len(runlog)}")
        if runlog:
            tail = runlog[-1]
            stdscr.addstr(max(4, h - 3), 0, f"Last: tool={tail.get('tool')} exit={tail.get('exit_code')} runner={tail.get('runner')}")
        stdscr.addstr(h - 1, 0, "Press any key to exit")
        stdscr.refresh()
        stdscr.getch()

    curses.wrapper(_draw)
