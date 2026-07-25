"""Guardrail: the detection-coverage table is the single source of truth for what SAGE can
find, and it must stay in sync with the declared severity table. This test exists because
coverage is spread across many scorers, which previously made it easy to misjudge whether a
class is confirmable."""

from __future__ import annotations

from sage.core.confirmation import _SEVERITY_BY_CLASS
from sage.core.detection_coverage import (
    CONFIRMED,
    DETECTION_COVERAGE,
    SUSPECTED,
    _TIERS,
    confirmable_classes,
    coverage_gaps,
    report_markdown,
    suspected_only_classes,
)


def test_coverage_table_matches_declared_severity_classes():
    # Every class with a severity must document its detection status, and vice versa. This is
    # the check that prevents a class from silently existing with unknown detectability.
    assert set(DETECTION_COVERAGE) == set(_SEVERITY_BY_CLASS)


def test_every_entry_has_a_valid_tier_and_mechanism():
    for name, cov in DETECTION_COVERAGE.items():
        assert cov.max_tier in _TIERS, f"{name} has invalid tier {cov.max_tier!r}"
        assert cov.mechanism.strip(), f"{name} has no mechanism"


def test_known_confirmable_classes_are_marked_confirmed():
    # Locks the finding that these are confirmable through shared multi-class probes/scorers,
    # not just dedicated probe kinds. Regressing any of these to suspected is a real change.
    for name in ("SQLi", "SSTI", "NoSQLi", "SSRF", "XXE", "RCE", "ArbitraryFileRead",
                 "OpenRedirect", "IDOR", "ReflectedXSS", "CRLFInjection"):
        assert DETECTION_COVERAGE[name].max_tier == CONFIRMED, name
    assert {"SQLi", "RCE", "ArbitraryFileRead", "OpenRedirect"} <= confirmable_classes()


def test_suspected_only_classes_are_the_honest_backlog():
    # SAST can only suspect these; they are never dynamically confirmed today.
    for name in ("UnsafeDeserialization", "CodeInjectionSink"):
        assert DETECTION_COVERAGE[name].max_tier == SUSPECTED, name
        assert name not in confirmable_classes()
    assert suspected_only_classes().isdisjoint(confirmable_classes())


def test_coverage_gaps_flags_high_severity_suspected_classes():
    gaps = coverage_gaps()
    # High-severity classes stuck at suspected must be surfaced as the backlog.
    assert "UnsafeDeserialization" in gaps
    assert "CodeInjectionSink" in gaps
    # A confirmed class must never appear as a gap.
    assert "SQLi" not in gaps


def test_report_renders_all_classes():
    report = report_markdown()
    for name in DETECTION_COVERAGE:
        assert name in report
