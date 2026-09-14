from __future__ import annotations

import json

from sage.execution import signal_packs
from sage.execution.signal_packs import api_exposure, ctf_wargame, generic_web


def test_packs_for_scopes_ctf_to_explicit_wargame_only():
    # profile="exploit" alone must NOT enable flag detection anymore — a real pentest/bounty
    # target run under the exploit profile has no CTF flags to find, and the heuristic can
    # only ever false-positive there.
    assert "ctf_wargame" not in signal_packs.packs_for(profile="safe", wargame=False)
    assert "ctf_wargame" not in signal_packs.packs_for(profile="normal", wargame=False)
    assert "ctf_wargame" not in signal_packs.packs_for(profile="exploit", wargame=False)
    assert "ctf_wargame" in signal_packs.packs_for(profile="safe", wargame=True)
    assert "ctf_wargame" in signal_packs.packs_for(profile="exploit", wargame=True)
    # generic + api exposure always present
    for names in (signal_packs.packs_for(), signal_packs.packs_for(wargame=True)):
        assert "generic_web" in names and "api_exposure" in names


def _values(hints):
    return {(h["type"], h["value"]) for h in hints}


def test_ctf_wargame_detects_flag_and_login_echo():
    body = 'welcome flag{sample_flag_value} <script>alert("hello guest")</script>'
    values = _values(ctf_wargame.impact_hints(body))
    assert ("secret", "flag{sample_flag_value}") in values
    assert ("vuln", "flag_like_secret_disclosed") in values
    assert ("capability", "challenge_goal_reached") in values
    assert ("auth_signal", "login_success:guest") in values


def test_ctf_wargame_ignores_plain_body():
    assert ctf_wargame.impact_hints("nothing interesting here") == []


def test_ctf_wargame_does_not_match_minified_js_class_definitions():
    # Real false positive observed against a live target: webpack/terser output routinely
    # names a class "dh", and `class X extends dh{...}` spans hundreds of non-whitespace,
    # non-`}` characters — the old permissive charset treated that as a "dh{...}" flag.
    body = 'const nb=class PathItem extends dh{get GET(){return this.get("get")}set GET(s){this.set("GET",s)}}'
    assert ctf_wargame.impact_hints(body) == []


def test_generic_web_detects_sql_error_and_command_output():
    body = "You have an error in your SQL syntax; uid=0(root) gid=0(root)"
    values = _values(generic_web.impact_hints(body, content_type="text/html"))
    assert ("vuln", "sql_error_disclosure") in values
    assert ("capability", "sql_input_reaches_parser") in values
    assert ("vuln", "command_execution_output") in values


def test_generic_web_command_output_suppressed_for_static_content_type():
    body = "uid=0(root) gid=0(root)"
    values = _values(generic_web.impact_hints(body, content_type="application/javascript"))
    assert ("vuln", "command_execution_output") not in values


def test_generic_web_marker_execution_requires_marker_and_ping():
    body = "PING 127.0.0.1: 64 bytes from 127.0.0.1 SAGEMARK done ping statistics"
    values = _values(generic_web.marker_execution_hints(["127.0.0.1 && echo SAGEMARK"], body))
    assert ("vuln", "command_execution_output") in values
    assert ("capability", "shell_command_execution") in values


def test_api_exposure_flags_privileged_document():
    body = json.dumps([{"id": 255, "classification": "confidential", "title": "budget"}])
    hints = api_exposure.json_exposure_hints("http://x/api/docs", "application/json", body)
    values = _values(hints)
    assert ("exposure", "privileged_document_id:255") in values
    assert ("endpoint", "http://x/doc/255") in values


def test_api_exposure_ignores_non_json():
    assert api_exposure.json_exposure_hints("http://x/", "text/html", "<html>") == []
