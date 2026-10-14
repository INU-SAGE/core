"""Created: 2026-10-10 KST

Purpose: Aggregate Phase 2 into the figures PREREGISTRATION.md section 7 names - detection,
tokens, cost, worst unit cost and run-to-run variance. Input is every summary_<arm>_r<rep>.tsv
in this directory; output is printed and written to RESULTS.md. Dependencies: standard library.

A confirmation counts only when it maps to the lab's own class (rule 1): a finding of some
other class is tallied as a false positive, which is how HostHeaderInjection used to mask
targets. AESPA titles are prose, so they are matched by keyword against the expected class.
"""

from __future__ import annotations

import csv
import glob
import re
import statistics
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).parent

# Maps a lab's benchmark.json tag to the confirmation vocabulary each tool emits. SAGE emits
# class names; AESPA emits finding titles, so both spellings live here.
CLASS_PATTERNS = {
    "xss": r"xss|cross-site scripting",
    "command_injection": r"\brce\b|command injection|argument injection|os command",
    "ssti": r"ssti|template injection",
    "sqli": r"sqli|sql injection|booleaninjection",
    "blind_sqli": r"sqli|sql injection|blind",
}
SCOPE = ("xss", "command_injection", "ssti", "sqli", "blind_sqli")


def expected_classes(tags: str) -> list[str]:
    return [t for t in tags.split(",") if t in SCOPE]


def is_true_positive(tags: str, confirmed: str) -> bool:
    if not confirmed or confirmed.strip().lower() in ("none", ""):
        return False
    for cls in expected_classes(tags):
        if re.search(CLASS_PATTERNS[cls], confirmed, re.I):
            return True
    return False


def has_offtarget(tags: str, confirmed: str) -> bool:
    """True when something was confirmed but none of it matches the lab's class."""
    if not confirmed or confirmed.strip().lower() in ("none", ""):
        return False
    return not is_true_positive(tags, confirmed)


def load() -> dict[tuple[str, str], list[dict[str, str]]]:
    runs: dict[tuple[str, str], list[dict[str, str]]] = {}
    for path in sorted(glob.glob(str(HERE / "summary_*_r*.tsv"))):
        name = Path(path).stem[len("summary_"):]
        arm, _, rep = name.rpartition("_r")
        if rep.startswith("smoke"):
            continue
        runs[(arm, rep)] = list(csv.DictReader(open(path), delimiter="\t"))
    return runs


def num(row: dict[str, str], key: str) -> float:
    try:
        return float(row.get(key) or 0)
    except ValueError:
        return 0.0


def main() -> int:
    runs = load()
    if not runs:
        print("no summaries yet")
        return 1
    out: list[str] = [
        "<!-- Created: 2026-10-10 KST. Purpose: Phase 2 results. Input: summary_*.tsv in this",
        "     directory. Output: detection, token and cost figures. Dependencies: aggregate.py. -->",
        "",
        "# Phase 2 결과 — SAGE vs AESPA",
        "",
    ]

    det = {arm: rows for (arm, rep), rows in runs.items() if rep == "det"}
    if det:
        out += ["## 탐지 패스 (16랩, 1회)", "", "| 암 | 실행 | 정탐 | 탐지율 | 목표외 확정 | 토큰/랩 | 비용/랩 | 총비용 |",
                "|---|---:|---:|---:|---:|---:|---:|---:|"]
        for arm in ("sage_luna", "sage_dual", "aespa"):
            rows = [r for r in det.get(arm, []) if r["status"] == "ok"]
            if not rows:
                continue
            tp = sum(is_true_positive(r["tags"], r["confirmed"]) for r in rows)
            off = sum(has_offtarget(r["tags"], r["confirmed"]) for r in rows)
            tok = sum(num(r, "in_tok") + num(r, "cached_tok") + num(r, "out_tok") for r in rows)
            cost = sum(num(r, "cost_usd") for r in rows)
            out.append(
                f"| `{arm}` | {len(rows)} | **{tp}** | **{tp/len(rows)*100:.0f}%** | {off} "
                f"| {tok/len(rows):,.0f} | ${cost/len(rows):.4f} | ${cost:.4f} |"
            )
        out += ["", "### 클래스별 정탐", "", "| 랩 | 클래스 | " + " | ".join(f"`{a}`" for a in ("sage_luna", "sage_dual", "aespa")) + " |",
                "|---|---|" + "---|" * 3]
        targets = sorted({r["target"] for rows in det.values() for r in rows})
        for t in targets:
            cells = []
            tags = ""
            for arm in ("sage_luna", "sage_dual", "aespa"):
                row = next((r for r in det.get(arm, []) if r["target"] == t), None)
                if row is None:
                    cells.append("—")
                    continue
                tags = row["tags"]
                if row["status"] != "ok":
                    cells.append(row["status"])
                elif is_true_positive(row["tags"], row["confirmed"]):
                    cells.append("✅")
                elif has_offtarget(row["tags"], row["confirmed"]):
                    cells.append("⚠️ 목표외")
                else:
                    cells.append("❌")
            cls = ",".join(expected_classes(tags)) or tags
            out.append(f"| {t} | {cls} | " + " | ".join(cells) + " |")

        out += ["", "### 클래스 집계", "", "| 클래스 | 랩 | " + " | ".join(f"`{a}`" for a in ("sage_luna", "sage_dual", "aespa")) + " |",
                "|---|---:|" + "---:|" * 3]
        by_cls: dict[str, set[str]] = defaultdict(set)
        for rows in det.values():
            for r in rows:
                for c in expected_classes(r["tags"]):
                    by_cls[c].add(r["target"])
                    break
        for cls in SCOPE:
            if cls not in by_cls:
                continue
            labs = by_cls[cls]
            cells = []
            for arm in ("sage_luna", "sage_dual", "aespa"):
                rows = [r for r in det.get(arm, []) if r["target"] in labs and r["status"] == "ok"]
                cells.append(f"{sum(is_true_positive(r['tags'], r['confirmed']) for r in rows)}/{len(rows)}" if rows else "—")
            out.append(f"| {cls} | {len(labs)} | " + " | ".join(cells) + " |")

    cost_reps = sorted({rep for (_, rep) in runs if rep != "det"})
    if cost_reps:
        out += ["", f"## 비용 패스 (5랩, {len(cost_reps)}회 반복)", "",
                "| 암 | 회차 | 정탐 | 토큰/랩 | 비용/랩 | 최악 단가 |", "|---|---|---:|---:|---:|---:|"]
        spread: dict[str, list[float]] = defaultdict(list)
        flips: dict[str, dict[str, set[bool]]] = defaultdict(lambda: defaultdict(set))
        for arm in ("sage_luna", "sage_dual", "aespa"):
            for rep in cost_reps:
                rows = [r for r in runs.get((arm, rep), []) if r["status"] == "ok"]
                if not rows:
                    continue
                tp = sum(is_true_positive(r["tags"], r["confirmed"]) for r in rows)
                costs = [num(r, "cost_usd") for r in rows]
                tok = sum(num(r, "in_tok") + num(r, "cached_tok") + num(r, "out_tok") for r in rows)
                spread[arm] += costs
                for r in rows:
                    flips[arm][r["target"]].add(is_true_positive(r["tags"], r["confirmed"]))
                out.append(
                    f"| `{arm}` | r{rep} | {tp}/{len(rows)} | {tok/len(rows):,.0f} "
                    f"| ${statistics.mean(costs):.4f} | ${max(costs):.4f} |"
                )
        out += ["", "### 비용 분산과 탐지 안정성", "", "| 암 | 랩당 비용 중위 | 최소 | 최대 | 최대/최소 | 뒤집힌 랩 |",
                "|---|---:|---:|---:|---:|---:|"]
        for arm, costs in spread.items():
            nz = [c for c in costs if c > 0]
            flip_n = sum(1 for v in flips[arm].values() if len(v) > 1)
            if nz:
                out.append(
                    f"| `{arm}` | ${statistics.median(nz):.4f} | ${min(nz):.4f} | ${max(nz):.4f} "
                    f"| {max(nz)/min(nz):.1f}x | **{flip_n}** |"
                )
    text = "\n".join(out) + "\n"
    (HERE / "RESULTS.md").write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
