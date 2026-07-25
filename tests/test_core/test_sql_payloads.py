from __future__ import annotations

from sage.core.sql_payloads import generate_boolean_pairs, infer_dialect, is_safe_boolean_pair


def test_string_grammar_contains_juice_shop_nested_context_and_lineage():
    pairs = generate_boolean_pairs("apple", observed_text="SQLITE_ERROR: near quote", limit=6)
    nested = next(pair for pair in pairs if pair["true"] == "apple')) OR 1=1--")
    assert nested["false"] == "apple')) OR 1=2--"
    assert nested["lineage"]["dialect_hint"] == "sqlite"
    assert nested["lineage"]["closing_parentheses"] == 2
    assert nested["lineage"]["non_extractive"] is True
    assert nested["lineage"]["candidate_id"].startswith("sql-")


def test_numeric_grammar_prefers_baseline_preserving_and_pair_is_causal():
    first = generate_boolean_pairs("17", limit=2)[0]
    assert first["mode"] == "baseline"
    assert first["true"] == "17 AND 1=1"
    assert first["false"] == "17 AND 1=2"
    assert is_safe_boolean_pair(first["true"], first["false"])


def test_grammar_rejects_extractive_or_destructive_pairs():
    assert not is_safe_boolean_pair("1 UNION SELECT 1", "1 UNION SELECT 2")
    assert not is_safe_boolean_pair("1; DROP TABLE users", "1; DROP TABLE accounts")
    assert not is_safe_boolean_pair("same", "different")


def test_dialect_inference_is_bounded_to_known_error_markers():
    assert infer_dialect("You have an error in your SQL syntax") == "mysql"
    assert infer_dialect("syntax error at or near foo") == "postgresql"
    assert infer_dialect("ordinary product response") == "unknown"
