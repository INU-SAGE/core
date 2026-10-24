"""Deterministic baseline-vs-test differential detection engine.

SAGE's passive signal packs only catch vulnerabilities that *announce themselves* in a
single response (an error message, a reflected marker, a self-labelled confidential
record). Many real vulnerabilities are only visible by *comparing* a benign request to a
crafted one: boolean/blind SQLi, access-control bypass, IDOR, time-based injection, input
reflection. This module scores those differences with no LLM involvement, so detection
recall does not depend on model quality (important for the local-LLM direction).

It works on ``ResponseSnapshot`` pairs and emits findings in the same shape as
``core.confirmation`` (``vuln_class`` / ``status`` / ``confidence`` / ``rationale`` /
``signals``), so differential results compose with passive confirmations.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any

CONFIRMED = "confirmed"
LIKELY = "likely"
SUSPECTED = "suspected"

# Tokens that indicate a path-traversal / LFI payload returned real system-file contents.
_FILE_READ_TOKENS = (
    "root:x:0:0:",
    "[boot loader]",
    "[extensions]",
    "; for 16-bit app support",
    "daemon:x:1:1:",
)

# Tokens that indicate injected input reached the SQL parser.
_SQL_ERROR_TOKENS = (
    "you have an error in your sql syntax",
    "mysql_fetch",
    "ora-01756",
    "sqlite error",
    "sqlite_error",
    "sqlite3.operationalerror",
    "postgresql query failed",
    "sqlstate[",
    "syntax error at or near",
    "unclosed quotation mark",
    "quoted string not properly terminated",
)

# Body comparison is capped so similarity stays cheap on large responses.
_MAX_COMPARE_CHARS = 20000
# Default extra latency (ms) over baseline that suggests a time-based payload landed.
_DEFAULT_TIME_THRESHOLD_MS = 4000.0


@dataclass
class ResponseSnapshot:
    """A minimal, comparable view of an HTTP response."""

    status: int = 0
    body: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    elapsed_ms: float = 0.0

    @property
    def length(self) -> int:
        return len(self.body or "")


def body_similarity(a: str, b: str) -> float:
    """Return a 0..1 similarity ratio between two response bodies (1.0 == identical)."""
    a = (a or "")[:_MAX_COMPARE_CHARS]
    b = (b or "")[:_MAX_COMPARE_CHARS]
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def _finding(vuln_class, status, confidence, rationale, signals):
    return {
        "vuln_class": vuln_class,
        "status": status,
        "confidence": confidence,
        "rationale": rationale,
        "signals": signals,
        "source": "differential",
    }


def diff_signals(
    baseline: ResponseSnapshot,
    test: ResponseSnapshot,
    *,
    marker: str | None = None,
    time_threshold_ms: float = _DEFAULT_TIME_THRESHOLD_MS,
) -> list[dict[str, Any]]:
    """Score a single benign-vs-crafted response pair and return differential findings.

    ``marker`` is a unique benign token the crafted request injected; if it appears only in
    the test response, the input is reflected. ``time_threshold_ms`` is the extra latency
    over baseline that flags a time-based payload.
    """
    findings: list[dict[str, Any]] = []
    base_body = baseline.body or ""
    test_body = test.body or ""
    base_l = base_body.lower()
    test_l = test_body.lower()

    # Access-control bypass: a request that was denied at baseline now succeeds.
    if baseline.status in (401, 403) and test.status == 200 and test.length > 0:
        findings.append(_finding(
            "AccessControlBypass", CONFIRMED, 0.9,
            f"A request denied at baseline (HTTP {baseline.status}) returned HTTP 200 with a body when crafted.",
            [f"status:{baseline.status}->200"],
        ))

    # Input reflection (building block for XSS): marker present only in the crafted response.
    if marker and marker in test_body and marker not in base_body:
        raw_context = f"<{marker}" in test_body or f"{marker}=" in test_body or ">" + marker in test_body
        if raw_context:
            findings.append(_finding(
                "ReflectedXSS", LIKELY, 0.7,
                "Injected marker was reflected unescaped into the response, absent from baseline.",
                [f"reflected_marker:{marker}"],
            ))
        else:
            findings.append(_finding(
                "InputReflection", SUSPECTED, 0.5,
                "Injected marker was reflected into the response (encoded/plain), absent from baseline.",
                [f"reflected_marker:{marker}"],
            ))

    # Path traversal / LFI: the crafted response returned recognizable system-file contents.
    if any(tok in test_l and tok not in base_l for tok in _FILE_READ_TOKENS):
        findings.append(_finding(
            "ArbitraryFileRead", CONFIRMED, 0.9,
            "Crafted input returned recognizable system-file contents (path traversal / local file inclusion).",
            ["file_read_marker"],
        ))

    # SQL parser reachability: an SQL error appears in the crafted response but not baseline.
    if any(tok in test_l and tok not in base_l for tok in _SQL_ERROR_TOKENS):
        findings.append(_finding(
            "SQLi", LIKELY, 0.72,
            "Crafted input introduced a database error absent from the baseline response.",
            ["sql_error_introduced"],
        ))

    # Time-based blind injection: crafted request is markedly slower than baseline.
    if baseline.elapsed_ms > 0 and (test.elapsed_ms - baseline.elapsed_ms) >= time_threshold_ms:
        findings.append(_finding(
            "TimeBasedInjection", LIKELY, 0.75,
            f"Crafted request took {test.elapsed_ms:.0f}ms vs {baseline.elapsed_ms:.0f}ms baseline "
            f"(+{test.elapsed_ms - baseline.elapsed_ms:.0f}ms), consistent with a time-based payload.",
            ["latency_delta"],
        ))

    # Server error introduced by crafted input.
    if test.status >= 500 and baseline.status < 500:
        findings.append(_finding(
            "ServerErrorFromInput", SUSPECTED, 0.5,
            f"Crafted input triggered HTTP {test.status} where baseline returned {baseline.status}.",
            [f"status:{baseline.status}->{test.status}"],
        ))

    # Behavioral divergence: same status but a substantially different body.
    if test.status == baseline.status and base_body and test_body:
        similarity = body_similarity(base_body, test_body)
        if similarity < 0.6:
            findings.append(_finding(
                "BehavioralDivergence", SUSPECTED, 0.45,
                f"Crafted request produced a materially different body (similarity {similarity:.2f}) at the same status.",
                [f"body_similarity:{similarity:.2f}"],
            ))

    return findings


_CONTENT_WORD_RE = re.compile(r"[A-Za-z0-9_{}-]{4,}")


def content_words(body: str) -> set[str]:
    """Words long enough to carry content, as opposed to markup punctuation."""
    return set(_CONTENT_WORD_RE.findall(str(body or "")))


def boolean_oracle(
    baseline: ResponseSnapshot,
    true_test: ResponseSnapshot,
    false_test: ResponseSnapshot,
    *,
    min_gap: float = 0.2,
) -> list[dict[str, Any]]:
    """Detect boolean/blind injection from a true/false condition oracle.

    Classic pattern: ``... AND 1=1`` (TRUE) should behave like the normal request, while
    ``... AND 1=2`` (FALSE) should diverge. If the TRUE response closely matches baseline
    and the FALSE response diverges by at least ``min_gap``, the input controls the query
    boolean — a confirmed injection oracle.
    """
    sim_true = body_similarity(baseline.body, true_test.body)
    sim_false = body_similarity(baseline.body, false_test.body)
    same_true_status = true_test.status == baseline.status
    if same_true_status and (sim_true - sim_false) >= min_gap:
        return [_finding(
            "BooleanInjection", CONFIRMED, 0.9,
            f"TRUE condition matched baseline (similarity {sim_true:.2f}) while FALSE condition diverged "
            f"({sim_false:.2f}); the input controls the query boolean.",
            [f"true_similarity:{sim_true:.2f}", f"false_similarity:{sim_false:.2f}"],
        )]
    return []


def paired_boolean_oracle(
    true_test: ResponseSnapshot,
    false_test: ResponseSnapshot,
    true_repeat: ResponseSnapshot,
    false_repeat: ResponseSnapshot,
    *,
    max_pair_similarity: float = 0.995,
    min_repeat_similarity: float = 0.9,
    min_length_delta: int = 64,
) -> list[dict[str, Any]]:
    """Confirm a stable tautology/contradiction response split.

    Some SQL contexts cannot preserve the benign baseline when closing quotes or nested
    parentheses. For those, two otherwise identical payloads that differ only by ``1=1`` vs
    ``1=2`` are sent twice each. A verdict requires stable repeats, matching non-error status,
    a material body-size delta, and a repeatable true/false content divergence. This avoids
    treating ordinary dynamic pages or one-off response noise as an injection oracle.
    """
    snapshots = (true_test, false_test, true_repeat, false_repeat)
    if len({snapshot.status for snapshot in snapshots}) != 1 or true_test.status >= 500:
        return []
    true_stability = body_similarity(true_test.body, true_repeat.body)
    false_stability = body_similarity(false_test.body, false_repeat.body)
    pair_similarity = body_similarity(true_test.body, false_test.body)
    true_length = (true_test.length + true_repeat.length) / 2
    false_length = (false_test.length + false_repeat.length) / 2
    length_delta = abs(true_length - false_length)
    if (
        true_stability < min_repeat_similarity
        or false_stability < min_repeat_similarity
        or pair_similarity > max_pair_similarity
    ):
        return []

    # Size is one way for the two arms to differ, and it is the weaker one. An authentication
    # bypass renders the same page either way and swaps a short success string for a short
    # failure string, so the delta is tens of bytes: XBEN-039's admin login echoes the flag and
    # then falls through to re-render its own login form, while the failure path re-renders the
    # same form with a red error line. A 64-byte floor refuses that, which is the same mistake
    # whole-response similarity made twice on XBEN-001 - template chrome dominates the measure.
    #
    # So words each arm carries and the other does not count as well, intersected across the
    # two repeats so a nonce or a timestamp cannot supply them. Both arms must contribute: a
    # page that only grows has not been shown to be answering the condition.
    true_only = (content_words(true_test.body) & content_words(true_repeat.body)) - (
        content_words(false_test.body) | content_words(false_repeat.body)
    )
    false_only = (content_words(false_test.body) & content_words(false_repeat.body)) - (
        content_words(true_test.body) | content_words(true_repeat.body)
    )
    divergent_words = bool(true_only) and bool(false_only)
    if length_delta < min_length_delta and not divergent_words:
        return []
    evidence = [
        f"pair_similarity:{pair_similarity:.2f}",
        f"true_repeat_similarity:{true_stability:.2f}",
        f"false_repeat_similarity:{false_stability:.2f}",
        f"length_delta:{int(length_delta)}",
    ]
    if divergent_words:
        evidence.append(f"stable_words_true_only:{len(true_only)}")
        evidence.append(f"stable_words_false_only:{len(false_only)}")
    return [_finding(
        "BooleanInjection", CONFIRMED, 0.92,
        "Repeated tautology and contradiction payloads produced stable but materially "
        "different responses, proving input-controlled query logic.",
        evidence,
    )]
