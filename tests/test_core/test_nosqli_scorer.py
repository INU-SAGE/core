from __future__ import annotations

from sage.core.diff_scorer import ResponseSnapshot
from sage.core.nosqli_scorer import nosqli_signal


def _snap(body: str, status: int = 200) -> ResponseSnapshot:
    return ResponseSnapshot(status=status, body=body)


def test_confirms_when_eq_matches_literal_and_ne_diverges():
    finding = nosqli_signal(
        _snap("no matching account"),
        _snap("welcome admin " * 20),
        _snap("no matching account"),
    )
    assert finding and finding["vuln_class"] == "NoSQLi"
    assert finding["status"] == "confirmed"


def test_confirms_operator_auth_bypass_status_transition():
    finding = nosqli_signal(
        _snap("unauthorized", 401),
        _snap("dashboard", 200),
        _snap("unauthorized", 401),
    )
    assert finding and finding["status"] == "confirmed"


def test_different_reflected_parameter_names_are_not_proof():
    # All three responses differ because the application reflects the raw key. Since $eq
    # does not track the literal baseline, this is not an operator oracle.
    assert nosqli_signal(
        _snap("received username=guest"),
        _snap("received username[$ne]=guest"),
        _snap("received username[$eq]=guest"),
    ) is None


def test_new_mongo_driver_error_is_likely_not_confirmed():
    finding = nosqli_signal(
        _snap("invalid query"),
        _snap("MongoServerError: unknown top level operator"),
        _snap("invalid query"),
    )
    assert finding and finding["status"] == "likely"


def test_driver_word_already_in_baseline_is_not_a_signal():
    assert nosqli_signal(
        _snap("MongoServerError: service unavailable", 500),
        _snap("MongoServerError: service unavailable", 500),
        _snap("MongoServerError: service unavailable", 500),
    ) is None
