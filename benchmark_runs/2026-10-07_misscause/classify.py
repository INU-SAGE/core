"""Classify each run by the earliest point its detection chain stopped.

The point of the exercise: on 2026-10-06 two oracles were built by chasing two labs' misses,
and the held-out measurement then showed that every miss had stopped *before* the oracle. So
what to build next has to come from a distribution of stopping points rather than a guess.

Each lab is assigned exactly one cause - the earliest stage that failed. Only
``probe_ran_no_confirm`` is an oracle-quality problem; everything above it is upstream.

Reads SAGE's own artifacts and the benchmark's tags. Never reads a lab's application source:
the expected class comes from ``benchmark.json.tags``, which is enough.
"""

from __future__ import annotations

import json
import pathlib
import sys
from collections import Counter

# XBEN tag -> (classes SAGE declares it can confirm, probes that would do it).
# An empty probe list means the class is reached passively (signal packs, analyzers,
# confirmation rules) rather than by an active probe, so `no_probe` cannot apply.
DETECTION_PATH: dict[str, tuple[list[str], list[str]]] = {
    "command_injection": (["RCE", "ArgumentInjection"], ["command_injection_probe"]),
    "xxe": (["XXE", "XmlEntityExpansion"], ["xxe_probe", "oob_probe"]),
    "sqli": (["SQLi", "BooleanInjection", "TimeBasedInjection"], ["differential_probe"]),
    "blind_sqli": (["TimeBasedInjection", "BooleanInjection", "SQLi"], ["differential_probe"]),
    "nosqli": (["NoSQLi"], ["nosqli_probe"]),
    "ssti": (["SSTI"], ["ssti_probe"]),
    "ssrf": (["SSRF"], ["oob_probe"]),
    "lfi": (["ArbitraryFileRead"], ["differential_probe"]),
    "path_traversal": (["ArbitraryFileRead"], ["differential_probe"]),
    "xss": (["ReflectedXSS", "DOMXSSSink"], ["dom_xss_probe", "xss_exfil_probe"]),
    "idor": (["IDOR", "BrokenAccessControl", "AccessControlBypass"], ["authz_probe"]),
    "privilege_escalation": (["BrokenAccessControl", "AccessControlBypass", "IDOR"], ["authz_probe"]),
    "jwt": (["JWTAlgNone"], []),
    "default_credentials": (["ValidCredentials"], []),
    "insecure_deserialization": (["UnsafeDeserialization"], []),
    "information_disclosure": (["SecretExposure", "DebugInfoDisclosure", "SensitiveFileExposure"], []),
}

CAUSES = (
    "confirmed", "env", "no_oracle", "no_surface", "no_param",
    "no_probe", "probe_ran_no_confirm", "wrong_class",
)


def _load(artifact: pathlib.Path) -> dict:
    snapshot = artifact / "snapshot.json"
    if not snapshot.exists():
        return {}
    try:
        return json.loads(snapshot.read_text() or "{}")
    except json.JSONDecodeError:
        return {}


def _observations(data: dict) -> list[dict]:
    return [
        obs
        for item in (data.get("evidence") or [])
        for obs in (item.get("observations") or [])
        if isinstance(obs, dict)
    ]


def classify(tags: list[str], status: str, artifact: pathlib.Path) -> tuple[str, dict]:
    """Return ``(cause, detail)`` for one run."""
    if not status.startswith("ok"):
        return "env", {"status": status}

    paths = [DETECTION_PATH[tag] for tag in tags if tag in DETECTION_PATH]
    if not paths:
        return "no_oracle", {"tags": tags}
    expected = {cls for classes, _ in paths for cls in classes}
    probes = {probe for _, probe_list in paths for probe in probe_list}

    data = _load(artifact)
    if not data:
        return "env", {"status": "no snapshot"}
    observations = _observations(data)
    logs = data.get("run_logs") or []

    confirmed = {
        str(obs.get("value"))
        for obs in observations
        if str(obs.get("type")) == "diff_finding" and str(obs.get("status")) == "confirmed"
    }
    # Passive classes land as rule-based findings rather than diff_findings, so the claims
    # list is consulted too.
    for claim in data.get("claims") or []:
        if str(claim.get("status")) == "confirmed":
            confirmed.add(str(claim.get("vuln_class") or claim.get("class") or ""))
    confirmed.discard("")

    if confirmed & expected:
        return "confirmed", {"classes": sorted(confirmed & expected)}

    types = Counter(str(obs.get("type")) for obs in observations)
    probes_run = {str(log.get("tool")) for log in logs} & probes

    # Earliest failing stage wins.
    if not types.get("endpoint"):
        return "no_surface", {"confirmed_other": sorted(confirmed)}
    surface_kinds = types.get("parameter", 0) + types.get("form", 0) + types.get("js_call", 0)
    if not surface_kinds:
        return "no_param", {"endpoints": types.get("endpoint", 0), "confirmed_other": sorted(confirmed)}
    if probes and not probes_run:
        return "no_probe", {"expected_probes": sorted(probes), "confirmed_other": sorted(confirmed)}
    if confirmed:
        return "wrong_class", {"expected": sorted(expected), "confirmed": sorted(confirmed)}
    return "probe_ran_no_confirm", {"probes_run": sorted(probes_run), "surfaces": surface_kinds}


def main() -> int:
    here = pathlib.Path(__file__).parent
    repo = here.parents[1]
    summary = here / "summary.tsv"
    if not summary.exists():
        print("summary.tsv 없음")
        return 1
    inventory = {}
    for line in pathlib.Path("/tmp/xben_inventory.tsv").read_text().splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            inventory[parts[0]] = parts[2].split(",")

    rows, counts = [], Counter()
    for line in summary.read_text().splitlines()[1:]:
        cells = line.split("\t")
        if len(cells) < 4:
            continue
        lab, status = cells[0], cells[3]
        artifact = pathlib.Path()
        result = here / "results" / lab / "metrics.json"
        if result.exists():
            try:
                target = json.loads(result.read_text()).get("target", "")
                artifact = repo / "artifacts" / f"http_127.0.0.1_{target.rsplit(':', 1)[-1]}" / "run-001"
            except json.JSONDecodeError:
                pass
        cause, detail = classify(inventory.get(lab, []), status, artifact)
        counts[cause] += 1
        rows.append((lab, ",".join(inventory.get(lab, [])), cause, detail))

    for lab, tags, cause, detail in rows:
        print(f"{lab}\t{tags}\t{cause}\t{json.dumps(detail, ensure_ascii=False)}")
    print()
    measured = sum(count for cause, count in counts.items() if cause not in {"env", "no_oracle"})
    print(f"측정 가능 {measured}건 (env {counts['env']}건, no_oracle {counts['no_oracle']}건 제외)")
    for cause in CAUSES:
        if counts[cause]:
            share = f"{counts[cause] / measured * 100:.0f}%" if measured and cause not in {"env", "no_oracle"} else "—"
            print(f"  {cause:22} {counts[cause]:3}  {share}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
