"""Created: 2026-10-10 KST

Purpose: Reclassify census rows whose landing page is a framework error page rather than the
application, per PREREGISTRATION.md section 3-1. Input is build_census.tsv; output is
build_census_classified.tsv plus a printed denominator. Dependencies: standard library.

The pattern list was fixed before the census finished and is not tuned to the data.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

ERROR_MARKERS = (
    "disallowedhost",
    "internal server error",
    "traceback (most recent call last)",
    "werkzeug debugger",
    "500 internal",
    "server error",
)

HERE = Path(__file__).parent


def is_app_error(title: str) -> bool:
    lowered = title.strip().lower()
    return any(marker in lowered for marker in ERROR_MARKERS)


def main() -> int:
    source = HERE / "build_census.tsv"
    if not source.exists():
        print(f"missing {source}", file=sys.stderr)
        return 1

    rows = list(csv.DictReader(source.open(), delimiter="\t"))
    reclassified: list[str] = []
    for row in rows:
        if row["build_status"] == "ok" and is_app_error(row.get("title", "")):
            row["build_status"] = "app_error"
            reclassified.append(f"{row['target']} ({row['title'].strip()})")

    target = HERE / "build_census_classified.tsv"
    with target.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=rows[0].keys(), delimiter="\t")
        writer.writeheader()
        writer.writerows(rows)

    counts: dict[str, int] = {}
    for row in rows:
        counts[row["build_status"]] = counts.get(row["build_status"], 0) + 1

    print(f"{len(rows)}랩 분류")
    for status, count in sorted(counts.items(), key=lambda item: -item[1]):
        print(f"  {status:12} {count}")
    print(f"\n분모(측정 가능) = {counts.get('ok', 0)}")
    if reclassified:
        print(f"\napp_error 재분류 {len(reclassified)}랩 — 분모에서 제외:")
        for line in reclassified:
            print(f"  {line}")

    usable = [r for r in rows if r["build_status"] == "ok"]
    by_class: dict[str, int] = {}
    for row in usable:
        for tag in row["tags"].split(","):
            by_class[tag] = by_class.get(tag, 0) + 1
    print("\n분모의 클래스 분포:")
    for tag, count in sorted(by_class.items(), key=lambda item: -item[1]):
        print(f"  {tag:20} {count}")
    strata: dict[str, int] = {}
    for row in usable:
        strata[row["stratum"]] = strata.get(row["stratum"], 0) + 1
    print(f"\n분모의 오염 층: {strata}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
