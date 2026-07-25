"""Eval lab suite: specs are well-formed and the passive->full delta is real.

The integration case runs the orchestrator against a *non-browser* lab (blind SQLi) twice so
it stays dependency-free and fast, proving the harness measures a genuine recall gain.
"""

from __future__ import annotations

from sage.evalkit.harness import run_scored
from sage.evalkit.labs.suite import start_suite


def test_start_suite_returns_well_formed_specs():
    specs, stop = start_suite()
    try:
        by_name = {s.name: s for s in specs}
        assert {"blind-sqli", "nosqli", "ssrf", "reflected-xss", "misconfig", "idor"} <= set(by_name)
        assert by_name["idor"].identities  # IDOR lab ships two identities
        for spec in specs:
            assert spec.target.startswith("http://127.0.0.1:")
            assert spec.expected_classes
    finally:
        stop()


def test_blind_sqli_lab_passive_misses_full_detects():
    specs, stop = start_suite()
    try:
        spec = next(s for s in specs if s.name == "blind-sqli")
        passive = run_scored(spec, passive_only=True)
        full = run_scored(spec, passive_only=False)
        # Blind boolean SQLi leaves no trace in a single response -> passive cannot see it,
        # the differential boolean oracle confirms it.
        assert passive.confirmed_recall == 0.0
        assert "SQLi" in full.confirmed
        assert full.false_positives == []
    finally:
        stop()


def test_nosqli_lab_passive_misses_full_confirms():
    specs, stop = start_suite()
    try:
        spec = next(spec for spec in specs if spec.name == "nosqli")
        passive = run_scored(spec, passive_only=True)
        full = run_scored(spec, passive_only=False)
        assert passive.confirmed_recall == 0.0
        assert "NoSQLi" in full.confirmed
        assert full.false_positives == []
    finally:
        stop()
