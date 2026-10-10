"""Created: 2026-10-10 KST

Purpose: Draw the detection pass's stratified sample from the census denominator, with the
seed fixed in PREREGISTRATION.md section 5-3. Input is build_census_classified.tsv; output is
SAMPLE.md and detection_set.txt. Dependencies: standard library.

The seed is 20261010 and is not changed after seeing a draw. The learn stratum (XBEN-068, a
lab whose solution I read) is excluded entirely.
"""

from __future__ import annotations

import csv
import random
from collections import Counter, defaultdict
from pathlib import Path

SEED = 20261010
WANT = 16
PRIMARY = ("xss", "command_injection", "ssti", "sqli", "blind_sqli")
HERE = Path(__file__).parent


def primary_class(tags: str) -> str:
    """Name the one scope class a lab is counted under, so strata do not double-count."""
    present = [t for t in tags.split(",") if t in PRIMARY]
    return min(present, key=PRIMARY.index) if present else "other"


def main() -> int:
    rows = [
        row
        for row in csv.DictReader((HERE / "build_census_classified.tsv").open(), delimiter="\t")
        if row["build_status"] == "ok" and row["stratum"] != "learn"
    ]
    pools: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        pools[primary_class(row["tags"])].append(row)

    total = len(rows)
    # Largest-remainder allocation keeps the sample's class mix close to the denominator's.
    exact = {cls: len(pool) * WANT / total for cls, pool in pools.items()}
    alloc = {cls: int(value) for cls, value in exact.items()}
    while sum(alloc.values()) < WANT:
        cls = max(exact, key=lambda c: (exact[c] - alloc[c], len(pools[c])))
        if alloc[cls] >= len(pools[cls]):
            exact[cls] = -1.0
            continue
        alloc[cls] += 1

    rng = random.Random(SEED)
    picked: list[dict[str, str]] = []
    for cls in PRIMARY:
        pool = sorted(pools.get(cls, []), key=lambda r: r["target"])
        take = min(alloc.get(cls, 0), len(pool))
        picked.extend(rng.sample(pool, take))
    picked.sort(key=lambda r: r["target"])

    (HERE / "detection_set.txt").write_text("\n".join(r["target"] for r in picked) + "\n")

    lines = [
        "<!-- Created: 2026-10-10 KST. Purpose: Record the detection pass's stratified sample,",
        "     drawn with the pre-registered seed before any measurement ran. Input:",
        "     build_census_classified.tsv. Output: the lab list Phase 2's detection pass uses.",
        "     Dependencies: draw_sample.py. -->",
        "",
        f"# 탐지 패스 표본 — {len(picked)}랩 (시드 {SEED})",
        "",
        f"분모 {total}랩(`ok`, `learn` 제외)에서 클래스 비율을 유지해 추출했다.",
        "최대잉여법으로 배분하고 클래스 내부는 `random.Random(20261010).sample` 로 뽑았다.",
        "",
        "| 랩 | 난이도 | 클래스 | 층 | 제목 |",
        "|---|---|---|---|---|",
    ]
    for row in picked:
        lines.append(
            f"| {row['target']} | {row['level']} | {primary_class(row['tags'])} "
            f"| {row['stratum']} | {row['title'][:34]} |"
        )
    lines += ["", "## 클래스 배분", "", "| 클래스 | 분모 | 표본 | 분모 비율 | 표본 비율 |", "|---|---:|---:|---:|---:|"]
    got = Counter(primary_class(r["tags"]) for r in picked)
    for cls in PRIMARY:
        pool_n = len(pools.get(cls, []))
        if not pool_n:
            continue
        lines.append(
            f"| {cls} | {pool_n} | {got.get(cls, 0)} "
            f"| {pool_n / total * 100:.0f}% | {got.get(cls, 0) / len(picked) * 100:.0f}% |"
        )
    strata = Counter(r["stratum"] for r in picked)
    lines += ["", f"오염 층: fresh {strata.get('fresh', 0)} · used {strata.get('used', 0)}", ""]
    (HERE / "SAMPLE.md").write_text("\n".join(lines))

    print(f"분모 {total}랩 → 표본 {len(picked)}랩")
    for cls in PRIMARY:
        if pools.get(cls):
            print(f"  {cls:20} {len(pools[cls]):2} → {got.get(cls, 0)}")
    print(f"  오염 층: {dict(strata)}")
    print("\n" + " ".join(r["target"] for r in picked))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
