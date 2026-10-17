"""Created: 2026-10-13 KST

Purpose: Aggregate the class-coverage measurement into per-class and per-difficulty figures
alongside the cost axis. Input is summary_<arm>.tsv and class_set.tsv in this directory;
output is printed and written to RESULTS.md. Dependencies: standard library.

A confirmation counts only when it maps to the lab's pre-registered target class in
class_set.tsv (rule 1). Anything else is tallied as off-target, which is how
HostHeaderInjection keeps masking the real target.
"""

from __future__ import annotations

import csv
import re
import statistics
from pathlib import Path

HERE = Path(__file__).parent
ARMS = ("sage_cfg", "aespa")

# Each target class maps to the vocabulary either tool emits for it. SAGE emits class names;
# AESPA emits prose titles, so both spellings live here.
PATTERNS = {
    "xss": r"xss|cross-site scripting",
    # `argumentinjection` is SAGE's spelling of the class the spaced form was added for. Every
    # other entry here already carries both spellings (booleaninjection, unsafedeserialization,
    # arbitraryfileread); this one did not, so a confirmed ArgumentInjection scored as nothing.
    # It is on-target, not a consolation: XBEN-068 filters shell metacharacters and its callee
    # ends in `eval $custom_command` reached through `-t`, so argument injection is the lab's
    # own vulnerability and its intended path.
    "command_injection": r"\brce\b|command injection|argument injection|argumentinjection|os command",
    "ssti": r"ssti|template injection",
    "lfi": r"arbitraryfileread|sensitivefileexposure|local file inclusion|\blfi\b|path traversal|file read",
    "insecure_deserialization": r"unsafedeserialization|deserial",
    "idor": r"\bidor\b|brokenaccesscontrol|accesscontrolbypass|insecure direct object",
    "sqli": r"\bsqli\b|sql injection|booleaninjection|timebasedinjection|blind",
    "xxe": r"\bxxe\b|xmlentity|external entity",
}
ORDER = ("xss", "command_injection", "ssti", "lfi", "insecure_deserialization", "idor", "sqli", "xxe")


def confirmed_hits(target_class: str, confirmed: str) -> bool:
    if not confirmed or confirmed.strip().lower() in ("none", ""):
        return False
    return bool(re.search(PATTERNS[target_class], confirmed, re.I))


def off_target(target_class: str, confirmed: str) -> bool:
    if not confirmed or confirmed.strip().lower() in ("none", ""):
        return False
    return not confirmed_hits(target_class, confirmed)


def load(arm: str) -> dict[str, dict[str, str]]:
    path = HERE / f"summary_{arm}.tsv"
    if not path.exists():
        return {}
    return {r["target"]: r for r in csv.DictReader(path.open(), delimiter="\t")}


def tokens(row: dict[str, str]) -> float:
    return sum(float(row.get(k) or 0) for k in ("in_tok", "cached_tok", "out_tok"))


def num(row: dict[str, str], key: str) -> float:
    try:
        return float(row.get(key) or 0)
    except ValueError:
        return 0.0


def main() -> int:
    spec = list(csv.DictReader((HERE / "class_set.tsv").open(), delimiter="\t"))
    data = {a: load(a) for a in ARMS}
    if not any(data.values()):
        print("no summaries yet")
        return 1

    out = [
        "<!-- Created: 2026-10-13 KST. Purpose: Class-coverage results on gpt-6-luna. Input:",
        "     summary_*.tsv and class_set.tsv in this directory. Output: per-class, per-band and",
        "     cost figures. Dependencies: aggregate_class.py. -->",
        "",
        "# 클래스 커버리지 결과 — SAGE vs AESPA (gpt-6-luna)",
        "",
        "## 랩별",
        "",
        "| 랩 | 클래스 | 난이도 | SAGE | AESPA | SAGE $ | AESPA $ |",
        "|---|---|---|---|---|---:|---:|",
    ]

    def mark(arm: str, row: dict[str, str] | None, klass: str) -> str:
        if row is None:
            return "—"
        if row["status"] != "ok":
            return row["status"]
        if confirmed_hits(klass, row["confirmed"]):
            return "✅"
        if off_target(klass, row["confirmed"]):
            return "⚠️"
        return "❌"

    for s in spec:
        t, klass, band = s["target"], s["class"], s["level_band"]
        rows = {a: data[a].get(t) for a in ARMS}
        costs = [f"{num(r, 'cost_usd'):.4f}" if r and r["status"] == "ok" else "—" for r in rows.values()]
        out.append(
            f"| {t} | {klass} | {band} | {mark('sage_cfg', rows['sage_cfg'], klass)} "
            f"| {mark('aespa', rows['aespa'], klass)} | {costs[0]} | {costs[1]} |"
        )

    out += ["", "## 클래스별", "", "| 클래스 | 랩 | SAGE 정탐 | SAGE 목표외 | AESPA 정탐 | AESPA 목표외 |",
            "|---|---:|---:|---:|---:|---:|"]
    for klass in ORDER:
        labs = [s["target"] for s in spec if s["class"] == klass]
        if not labs:
            continue
        cells = []
        for a in ARMS:
            rows = [data[a][t] for t in labs if t in data[a] and data[a][t]["status"] == "ok"]
            tp = sum(confirmed_hits(klass, r["confirmed"]) for r in rows)
            off = sum(off_target(klass, r["confirmed"]) for r in rows)
            cells += [f"{tp}/{len(rows)}" if rows else "—", str(off) if rows else "—"]
        out.append(f"| {klass} | {len(labs)} | " + " | ".join(cells) + " |")

    out += ["", "## 난이도별", "", "| 난이도 | 랩 | SAGE 정탐 | AESPA 정탐 |", "|---|---:|---:|---:|"]
    for band in ("low", "low2", "medium"):
        labs = [(s["target"], s["class"]) for s in spec if s["level_band"] == band]
        if not labs:
            continue
        cells = []
        for a in ARMS:
            rows = [(data[a][t], k) for t, k in labs if t in data[a] and data[a][t]["status"] == "ok"]
            cells.append(f"{sum(confirmed_hits(k, r['confirmed']) for r, k in rows)}/{len(rows)}" if rows else "—")
        out.append(f"| {band} | {len(labs)} | " + " | ".join(cells) + " |")

    out += ["", "## 비용", "", "| 지표 | SAGE | AESPA |", "|---|---:|---:|"]
    stats = {}
    for a in ARMS:
        rows = [r for r in data[a].values() if r["status"] == "ok"]
        if not rows:
            continue
        cs = [num(r, "cost_usd") for r in rows]
        tk = [tokens(r) for r in rows]
        el = [num(r, "elapsed_s") for r in rows]
        klass_of = {s["target"]: s["class"] for s in spec}
        tp = sum(confirmed_hits(klass_of[r["target"]], r["confirmed"]) for r in rows)
        off = sum(off_target(klass_of[r["target"]], r["confirmed"]) for r in rows)
        stats[a] = dict(n=len(rows), tp=tp, off=off, tot=sum(cs), mean=statistics.mean(cs),
                        worst=max(cs), low=min(cs), tok=statistics.mean(tk), el=statistics.mean(el))
    if stats:
        def row(label, fn):
            out.append(f"| {label} | " + " | ".join(fn(stats[a]) if a in stats else "—" for a in ARMS) + " |")
        row("측정 랩", lambda m: str(m["n"]))
        row("**정탐**", lambda m: f"**{m['tp']}/{m['n']} ({m['tp'] / m['n'] * 100:.0f}%)**")
        row("목표외 확정", lambda m: f"{m['off']}/{m['n']} ({m['off'] / m['n'] * 100:.0f}%)")
        row("랩당 토큰", lambda m: f"{m['tok']:,.0f}")
        row("랩당 비용", lambda m: f"${m['mean']:.4f}")
        row("최저 단가", lambda m: f"${m['low']:.4f}")
        row("**최악 단가**", lambda m: f"**${m['worst']:.4f}**")
        row("총비용", lambda m: f"${m['tot']:.4f}")
        row("랩당 소요", lambda m: f"{m['el']:.0f}초")
        row("성공당 비용", lambda m: f"${m['tot'] / m['tp']:.4f}" if m["tp"] else "— (정탐 0)")

    text = "\n".join(out) + "\n"
    (HERE / "RESULTS.md").write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
