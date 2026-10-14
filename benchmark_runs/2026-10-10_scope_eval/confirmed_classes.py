"""Print the confirmed vulnerability classes of a SAGE run, comma separated.

Reads the evidence store rather than ``report.md``: the report is written only when a run
finishes, and a deterministic offline run can be cut off by the wall clock after its probes
have already produced findings. Discarding those would record a detection as a miss.

Nothing here touches the lab's own source, which the held-out split forbids until measurement
completes.
"""

from __future__ import annotations

import json
import pathlib
import sys

_CONFIRMED = "confirmed"


def confirmed_classes(artifact_dir: str) -> list[str]:
    if not artifact_dir:
        return []
    snapshot = pathlib.Path(artifact_dir) / "snapshot.json"
    if not snapshot.exists():
        return []
    try:
        data = json.loads(snapshot.read_text() or "{}")
    except json.JSONDecodeError:
        return []
    found: list[str] = []
    for item in data.get("evidence", []) or []:
        for observation in item.get("observations", []) or []:
            if str(observation.get("type", "")) != "diff_finding":
                continue
            if str(observation.get("status", "")) != _CONFIRMED:
                continue
            value = str(observation.get("value", ""))
            if value and value not in found:
                found.append(value)
    return found


if __name__ == "__main__":
    print(",".join(confirmed_classes(sys.argv[1] if len(sys.argv) > 1 else "")))
