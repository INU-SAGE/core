"""Created: 2026-10-14 KST

Purpose: Decide, for each diagnosed lab, whether SAGE never found an injectable parameter or
found one and failed to confirm. Input is this directory's results/<lab>/artifact trees;
output is printed. Dependencies: standard library.

The distinction is the whole point: "no parameter" is crawler and surface work, while "probe
ran, nothing confirmed" is oracle work. Guessing between them is what made the
command-injection and XXE oracles worthless earlier in this session.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent


def load(path: Path):
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


def main() -> int:
    print(f"{'랩':14} {'후보':>4} {'파라미터':>8} {'프로브':34} {'확정'}")
    for result in sorted(HERE.glob("results/*/artifact")):
        lab = result.parent.name
        cands = load(result / "candidates.json") or []
        if isinstance(cands, dict):
            cands = cands.get("candidates") or cands.get("items") or []
        params = set()
        for c in cands if isinstance(cands, list) else []:
            if not isinstance(c, dict):
                continue
            for key in ("param", "parameter", "field", "name"):
                if c.get(key):
                    params.add(str(c[key]))

        runlog = load(result / "runlog.json") or []
        probes = Counter()
        for step in runlog if isinstance(runlog, list) else []:
            if not isinstance(step, dict):
                continue
            tool = str(step.get("tool") or "")
            if tool.endswith("_probe"):
                probes[tool] += 1

        findings = load(result / "findings") if (result / "findings").is_file() else None
        confirmed = []
        ver = load(result / "verification.json") or {}
        if isinstance(ver, dict):
            for item in ver.get("confirmed") or ver.get("findings") or []:
                if isinstance(item, dict) and item.get("vuln_class"):
                    confirmed.append(item["vuln_class"])

        probe_str = " ".join(f"{k.replace('_probe','')}×{v}" for k, v in probes.most_common(4)) or "—"
        print(f"{lab:14} {len(cands):4} {len(params):8} {probe_str:34} {','.join(sorted(set(confirmed))) or '—'}")
        if params:
            print(f"{'':14} params: {', '.join(sorted(params)[:8])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
