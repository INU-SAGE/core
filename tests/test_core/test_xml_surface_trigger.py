"""Reaching every surface that takes an XML body, by media type and shape rather than by name.

The probe used to trigger only on an XML body seen in a JS call, which was the dev lab's own
delivery mechanism frozen into a condition: XML arriving through a plain form field or an
upload was unreachable, so the oracle was never even asked. These tests fix the replacement
to standards-derived signals and pin that no field-name heuristic crept back in.
"""

from __future__ import annotations

import inspect
import json

from sage.core import planner_followups, xxe_scorer as scorer
from sage.core.planner import AdaptivePlannerSelfCorrection


# --- media type, from the registry rather than from any application -------------------------

def test_registered_xml_media_types_are_recognised():
    for value in (
        "application/xml",
        "text/xml",
        "text/xml; charset=utf-8",
        "application/soap+xml",
        "image/svg+xml",
        "application/xhtml+xml",
        "application/rss+xml",
    ):
        assert scorer.is_xml_media_type(value), value


def test_non_xml_media_types_are_rejected():
    for value in ("application/json", "text/html", "text/plain", "multipart/form-data", ""):
        assert not scorer.is_xml_media_type(value), value


# --- shape, never the carrying field's name ------------------------------------------------

def test_xml_shape_is_judged_from_the_body():
    assert scorer.looks_like_xml('<?xml version="1.0"?><a/>')
    assert scorer.looks_like_xml("<GetAccount><id>1</id></GetAccount>")
    assert scorer.looks_like_xml("  <wrapped><x/></wrapped>  ")


def test_non_xml_bodies_are_rejected():
    for body in ("<br>", '{"a": 1}', "plain text", "", "<unclosed>text"):
        assert not scorer.looks_like_xml(body), body


# --- behavioural precondition ---------------------------------------------------------------

def test_differing_responses_mean_an_xml_parser_is_on_the_path():
    assert scorer.xml_parser_reachable("<Resp><ok/></Resp>", "400 bad request")


def test_identical_responses_mean_the_body_is_never_parsed_as_xml():
    assert not scorer.xml_parser_reachable("same", "same")


def test_a_failed_request_is_not_a_reachable_parser():
    assert not scorer.xml_parser_reachable(None, "x")
    assert not scorer.xml_parser_reachable("x", None)


# --- the forbidden signals, pinned ----------------------------------------------------------

def test_the_trigger_contains_no_field_name_heuristic():
    # The held-out labs named their XML surfaces `xml`, `addbook` and `image`. Matching any of
    # those would be memorising one application's wording rather than describing the class.
    source = inspect.getsource(planner_followups.WebFollowupBuilder.xml_entity_followups)
    body = source.split('"""', 2)[-1]  # the docstring explains the history; the code must not
    for token in ('"xml"', "'xml'", "addbook", "image"):
        assert token not in body, token


# --- scheduling, per channel ----------------------------------------------------------------

def _run(monkeypatch, observations, scan_mode="balanced"):
    monkeypatch.setenv("SAGE_OFFLINE_MODE", "1")
    monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    return planner.self_correct(
        step={"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}},
        result={"exit_code": 0},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode=scan_mode,
        instruction="find issues",
        force=True,
    )


def _probe_params(steps):
    return [step.get("params", {}) for step in steps if step.get("tool") == "xxe_probe"]


def _form(fields, *, file_fields=None, method="POST", action="http://example.com/submit"):
    return {
        "type": "form",
        "value": json.dumps({
            "action": action, "method": method, "enctype": "",
            "fields": fields, "file_fields": file_fields or [],
            "source_url": "http://example.com/",
        }),
        "confidence": 0.85,
    }


def test_plain_form_schedules_the_probe_on_its_first_field(monkeypatch):
    # No name is inspected: the probe itself decides whether an XML parser is on this path.
    params = _probe_params(_run(monkeypatch, [_form(["document", "title"])]))
    assert params, "a body-posting form did not reach the entity probe"
    assert params[0]["field"] == "document"
    assert "xml_template" not in params[0]        # synthesised, so the precondition applies


def test_a_form_named_nothing_like_xml_still_reaches_the_probe(monkeypatch):
    params = _probe_params(_run(monkeypatch, [_form(["payload"])]))
    assert params and params[0]["field"] == "payload"


def test_upload_field_uses_the_upload_channel(monkeypatch):
    params = _probe_params(_run(monkeypatch, [_form(["name", "doc"], file_fields=["doc"])]))
    assert params and params[0]["upload_field"] == "doc"
    assert "field" not in params[0]


def test_get_forms_are_not_scheduled(monkeypatch):
    assert not _probe_params(_run(monkeypatch, [_form(["q"], method="GET")]))


def test_observed_xml_call_goes_straight_to_the_oracle(monkeypatch):
    xml = "<GetAccountInfoRequest><account_id>1</account_id></GetAccountInfoRequest>"
    spec = {
        "url": "http://example.com/soap", "method": "POST",
        "content_type": "application/xml", "body_fields": [], "body_template": xml,
        "body_source": "static_literal", "source_url": "http://example.com/dash",
    }
    params = _probe_params(_run(monkeypatch, [{"type": "js_call", "value": json.dumps(spec), "confidence": 0.84}]))
    assert params and params[0]["xml_template"] == xml   # observed, so no precondition needed


def test_observed_call_with_a_non_xml_body_is_not_scheduled(monkeypatch):
    spec = {
        "url": "http://example.com/api", "method": "POST",
        "content_type": "application/json", "body_fields": [], "body_template": '{"a": 1}',
        "body_source": "static_literal", "source_url": "http://example.com/dash",
    }
    assert not _probe_params(_run(monkeypatch, [{"type": "js_call", "value": json.dumps(spec), "confidence": 0.84}]))


def test_scheduling_stays_bounded(monkeypatch):
    forms = [_form([f"f{i}"], action=f"http://example.com/s{i}") for i in range(6)]
    assert len(_probe_params(_run(monkeypatch, forms))) <= 2
