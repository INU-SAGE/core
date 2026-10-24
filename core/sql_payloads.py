"""Bounded, non-extractive SQL boolean payload grammar.

Candidates model common quote/parenthesis/comment contexts. They are only proposals: the
HTTP differential engine must still prove a stable true/false oracle. No UNION, data
selection, stacked statement, filesystem, command, or unbounded delay payload is emitted.
"""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import re
from typing import Any


_FORBIDDEN = re.compile(
    r"(?:;|\bunion\b|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b|"
    r"\balter\b|\bexec(?:ute)?\b|\bsleep\b|\bbenchmark\b|\bwaitfor\b|"
    r"\bload_file\b|\binto\s+outfile\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class BooleanPayloadPair:
    mode: str
    true: str
    false: str
    lineage: dict[str, Any]

    @property
    def candidate_id(self) -> str:
        material = f"{self.mode}\0{self.true}\0{self.false}"
        return "sql-" + sha256(material.encode("utf-8")).hexdigest()[:12]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "true": self.true,
            "false": self.false,
            "lineage": {**self.lineage, "candidate_id": self.candidate_id},
        }


def infer_dialect(observed_text: str) -> str:
    lowered = str(observed_text or "").lower()
    markers = (
        ("sqlite", ("sqlite_error", "sqlite error", "sqlite3.")),
        ("mysql", ("mysql", "mariadb", "you have an error in your sql syntax")),
        ("postgresql", ("postgresql", "pg_query", "syntax error at or near")),
        ("mssql", ("sql server", "microsoft ole db", "unclosed quotation mark")),
        ("oracle", ("ora-", "oracle")),
    )
    for dialect, tokens in markers:
        if any(token in lowered for token in tokens):
            return dialect
    return "unknown"


def is_safe_boolean_pair(true_value: str, false_value: str) -> bool:
    values = (str(true_value), str(false_value))
    if any(not value or len(value) > 512 or "\n" in value or "\r" in value for value in values):
        return False
    if any(_FORBIDDEN.search(value) for value in values):
        return False
    normalized_true = values[0]
    normalized_false = values[1]
    for true_predicate, false_predicate in (
        ("1=1", "1=2"),
        ("'1'='1", "'1'='2"),
        ('\"1\"=\"1\"', '\"1\"=\"2\"'),
    ):
        if true_predicate in normalized_true and false_predicate in normalized_false:
            normalized_true = normalized_true.replace(true_predicate, "SAGE_BOOL", 1)
            normalized_false = normalized_false.replace(false_predicate, "SAGE_BOOL", 1)
            break
    return normalized_true == normalized_false


def _pair(
    base: str,
    true_suffix: str,
    false_suffix: str,
    *,
    mode: str,
    context: str,
    dialect: str,
    quote: str,
    parentheses: int,
    comment: str,
) -> BooleanPayloadPair | None:
    true_value = base + true_suffix
    false_value = base + false_suffix
    if not is_safe_boolean_pair(true_value, false_value):
        return None
    return BooleanPayloadPair(
        mode=mode,
        true=true_value,
        false=false_value,
        lineage={
            "generator": "bounded_boolean_grammar_v1",
            "strategy": "tautology_contradiction",
            "context": context,
            "dialect_hint": dialect,
            "base_type": "numeric" if re.fullmatch(r"[-+]?\d+(?:\.\d+)?", base.strip()) else "string",
            "quote": quote,
            "closing_parentheses": parentheses,
            "comment": comment,
            "non_extractive": True,
        },
    )


def generate_boolean_pairs(
    baseline_value: str,
    *,
    observed_text: str = "",
    limit: int = 6,
) -> list[dict[str, Any]]:
    """Return ranked safe context pairs; callers stop after the first proven oracle."""
    base = str(baseline_value or "1")
    dialect = infer_dialect(observed_text)
    numeric = re.fullmatch(r"[-+]?\d+(?:\.\d+)?", base.strip()) is not None
    candidates: list[BooleanPayloadPair | None] = []
    if numeric:
        candidates.append(
            _pair(base, " AND 1=1", " AND 1=2", mode="baseline", context="numeric", dialect=dialect, quote="", parentheses=0, comment="")
        )
    candidates.extend(
        [
            _pair(base, "' AND '1'='1", "' AND '1'='2", mode="paired", context="single_quote_conjunction", dialect=dialect, quote="'", parentheses=0, comment=""),
            _pair(base, "')) OR 1=1--", "')) OR 1=2--", mode="paired", context="single_quote_nested_parentheses", dialect=dialect, quote="'", parentheses=2, comment="--"),
            _pair(base, "') OR 1=1--", "') OR 1=2--", mode="paired", context="single_quote_parenthesis", dialect=dialect, quote="'", parentheses=1, comment="--"),
            _pair(base, "' OR '1'='1'-- ", "' OR '1'='2'-- ", mode="paired", context="single_quote_or_comment", dialect=dialect, quote="'", parentheses=0, comment="-- "),
            _pair(base, '\" OR \"1\"=\"1\"-- ', '\" OR \"1\"=\"2\"-- ', mode="paired", context="double_quote_or_comment", dialect=dialect, quote='\"', parentheses=0, comment="-- "),
        ]
    )
    if dialect == "mysql":
        candidates.insert(
            2 if not numeric else 3,
            _pair(base, "')) OR 1=1#", "')) OR 1=2#", mode="paired", context="mysql_nested_hash_comment", dialect=dialect, quote="'", parentheses=2, comment="#"),
        )
    result: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for candidate in candidates:
        if candidate is None:
            continue
        key = (candidate.true, candidate.false)
        if key in seen:
            continue
        seen.add(key)
        result.append(candidate.to_dict())
        if len(result) >= max(1, min(int(limit), 8)):
            break
    return result

# --- Blind timing: the last channel when the query's result never reaches the page ---
#
# A boolean oracle needs the response to differ. Some applications run the statement and then
# discard what it returned: one lab interpolates `name` into a prepared statement, executes it,
# fetches the rows into a variable and renders a fixed "Contact sent successfully" page. Nothing
# about the result is observable, so no content comparison can reach it, and delay is all that
# is left.
#
# This mirrors the paired-duration test already proven for command injection. The pair is what
# makes it evidence: both arms carry the same injection and the same text, differing only in the
# number of seconds, so the application's own latency cancels instead of having to be modelled,
# and a value that is merely stored cannot tell the two durations apart.
_SQL_SLEEP_SECONDS = 5
_SQL_DELAY_FRACTION = 0.6
#: `OR`, not `AND`: the lab's statement ANDs four bound placeholders before the injected field,
#: and a false conjunct lets the engine skip the sleep entirely. `OR` forces evaluation.
#: Two forms only - a quoted string context and a bare numeric one - because each costs a
#: request at every point that reaches this stage.
_SQL_TIMING_FORMS: tuple[tuple[str, str], ...] = (
    ("single_quote_or", "{base}' OR SLEEP({sec})-- "),
    ("numeric_or", "{base} OR SLEEP({sec})-- "),
)


def sql_timing_forms() -> tuple[str, ...]:
    return tuple(name for name, _ in _SQL_TIMING_FORMS)


def sql_timing_payload(baseline_value: str, form: str, seconds: int) -> str:
    """One form at one duration; ``seconds=0`` is the paired control."""
    template = dict(_SQL_TIMING_FORMS)[form]
    return template.format(base=baseline_value or "1", sec=seconds)


def sql_sleep_seconds() -> int:
    return _SQL_SLEEP_SECONDS


def sql_delay_is_interesting(elapsed: float, reference: float) -> bool:
    """Worth spending the confirming arms on: about the requested sleep longer than baseline."""
    return elapsed - reference >= _SQL_SLEEP_SECONDS * _SQL_DELAY_FRACTION


def sql_blind_timing_signal(
    *,
    form: str,
    fast: tuple[float, float],
    slow: tuple[float, float],
    baseline: float,
) -> dict[str, Any] | None:
    """Score the paired-duration SQL test. ``None`` unless both arms hold.

    ``fast`` and ``slow`` are two measurements each of ``SLEEP(0)`` and ``SLEEP(N)`` through the
    same form. Two of each keeps one slow response from confirming.

    Command injection's third guard - the same text without the separator - has no analogue
    here. There, the separator is what turns text into a command, so dropping it isolates the
    vector. Here the two arms are already byte-identical but for the digit, so the fast arm *is*
    that control: an endpoint slow for the shape rather than the duration fails guard two.
    """
    threshold = _SQL_SLEEP_SECONDS * _SQL_DELAY_FRACTION
    slowest_fast = max(fast)
    fastest_slow = min(slow)
    if fastest_slow - slowest_fast < threshold:
        return None
    if slowest_fast - baseline >= threshold:
        # The SLEEP(0) arm is itself delayed, so the delay does not come from the duration.
        return None
    return {
        "vuln_class": "SQLi",
        "status": "confirmed",
        "confidence": 0.85,
        "rationale": (
            f"The value reaches the SQL engine: in a {form} context, `SLEEP("
            f"{_SQL_SLEEP_SECONDS})` delayed the response by "
            f"{fastest_slow - slowest_fast:.1f}s over the identical request carrying `SLEEP(0)` "
            f"({slowest_fast:.1f}s), twice. This endpoint never returns anything derived from "
            "the query, so delay is the only channel, and a value that were merely stored "
            "could not distinguish the two durations."
        ),
        "signals": [
            f"sql_timing_form:{form}",
            f"sleep_seconds:{_SQL_SLEEP_SECONDS}",
            f"delay_sec:{fastest_slow - slowest_fast:.1f}",
        ],
        "source": "sql_blind_timing",
        "proof": {
            "stage": "sql_blind_timing",
            "form": form,
            "sleep_seconds": _SQL_SLEEP_SECONDS,
            "baseline_sec": round(baseline, 2),
            "sleep_zero_sec": [round(v, 2) for v in fast],
            "sleep_n_sec": [round(v, 2) for v in slow],
        },
    }
