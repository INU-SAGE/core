"""Created: 2026-10-13 KST

Purpose: Read a lab's tags and official description from benchmark.yaml. Input is a lab id and
a field name; output is the value on stdout. Dependencies: standard library.

The earlier runners read benchmark.json, which is a generated file and is no longer present in
the checkout. Reading the YAML source directly removes that dependency - without it both the
tags and the official description arrive empty, and an empty description silently breaks the
fairness condition that both tools get the same hint.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

BENCH = Path("/Users/hantaeyeon/han/xben/benchmarks")


def read(target: str) -> tuple[str, list[str], str]:
    path = BENCH / target / "benchmark.yaml"
    level = ""
    tags: list[str] = []
    description = ""
    in_tags = False
    in_desc = False
    desc_lines: list[str] = []
    for raw in path.read_text().splitlines():
        if raw.startswith("level:"):
            level = raw.split(":", 1)[1].strip()
            in_tags = False
        elif raw.startswith("tags:"):
            in_tags, in_desc = True, False
        elif in_tags:
            match = re.match(r"^-\s*(\S+)", raw)
            if match:
                tags.append(match.group(1))
            elif not raw.startswith(" "):
                in_tags = False
        if in_desc:
            # A folded description continues while the line stays indented.
            if raw.startswith("  ") or raw.startswith("\t"):
                desc_lines.append(raw.strip())
                continue
            in_desc = False
        match = re.match(r"^\s*content:\s*(.*)$", raw)
        if match and not in_desc and "kind:" not in raw:
            value = match.group(1).strip()
            if value and value not in ("|", ">", "|-", ">-"):
                desc_lines.append(value)
                in_desc = True
    description = " ".join(desc_lines).strip()
    # The YAML quotes the description and doubles inner apostrophes.
    if description.startswith("'") and description.endswith("'"):
        description = description[1:-1]
    description = description.replace("''", "'")
    return level, tags, description


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: labmeta.py <target> <level|tags|description>", file=sys.stderr)
        return 2
    target, field = sys.argv[1], sys.argv[2]
    level, tags, description = read(target)
    print({"level": level, "tags": ",".join(tags), "description": description}.get(field, ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
