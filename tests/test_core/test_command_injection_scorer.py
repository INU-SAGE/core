"""Command/argument injection oracles: execution proof without reading any secret.

The reflection cases matter most: the measured target echoes the submitted value back in its
JSON response, so a marker-containment check alone would confirm every reflecting parameter.
"""

from __future__ import annotations

import html
from urllib.parse import quote

from sage.core import command_injection_scorer as scorer
from sage.core.command_injection_scorer import execution_output_signal

# Verbatim help output of the measured lab's shell script, which is what a leading-dash value
# makes the invoked program print.
_USAGE = """Usage: check_service.sh [-t type] [service_name]
Types:
  systemctl - Check if a systemd service is active (default)
  ps - Check if a process with the specified name is running
  custom - Execute a custom command to determine service status
Example:
  check_service.sh -t systemctl apache2
  check_service.sh -t custom "/bin/myservice status"
"""


def test_marker_echoed_beyond_reflection_confirms_execution():
    payload = "apache; echo sagecxdeadbeef12"
    # Endpoint reflects the payload AND the command ran: marker appears twice.
    body = f'{{"service_name":"{payload}","status":"sagecxdeadbeef12"}}'
    finding = scorer.execution_output_signal(body, payload, "sagecxdeadbeef12")
    assert finding is not None
    assert finding["vuln_class"] == "RCE"
    assert finding["status"] == "confirmed"


def test_pure_reflection_of_the_payload_is_not_execution():
    payload = "apache; echo sagecxdeadbeef12"
    body = f'{{"service_name":"{payload}","status":"false"}}'   # marker only inside the echo
    assert scorer.execution_output_signal(body, payload, "sagecxdeadbeef12") is None


def test_absent_marker_is_not_execution():
    # A filtered request: the payload never reached a shell, so the marker cannot appear.
    marker = "sagecxdeadbeef12"
    body = '{"error":"Invalid service name"}'
    assert scorer.execution_output_signal(body, f"apache; echo {marker}", marker) is None


def test_usage_output_confirms_argument_injection():
    finding = scorer.interface_disclosure_signal(_USAGE, '{"status":"true"}', "-h")
    assert finding is not None
    assert finding["vuln_class"] == "ArgumentInjection"
    assert finding["status"] == "confirmed"
    assert "command_argument_injection" in finding["signals"]


def test_option_error_alone_confirms_argument_injection():
    body = "sh: 1: getopts: illegal option -- q"
    assert scorer.interface_disclosure_signal(body, "ok", "-q") is not None


def test_prose_usage_without_a_synopsis_is_not_disclosure():
    # An ordinary app sentence must not be read as a program describing its own options.
    body = "Usage: this field records your monthly data usage in gigabytes."
    assert scorer.interface_disclosure_signal(body, "ok", "-h") is None


def test_baseline_that_already_shows_usage_is_not_disclosure():
    # A help page reachable without any injection proves nothing about the command line.
    assert scorer.interface_disclosure_signal(_USAGE, _USAGE, "-h") is None


def test_exec_option_candidate_pairs_the_synopsis_option_with_the_exec_value():
    assert scorer.exec_option_candidates(_USAGE)[0] == "-t custom"


def test_usage_embedded_in_a_json_string_still_yields_the_candidate():
    # How the usage is really reached: inside a JSON field, so the program's line breaks
    # arrive as the two characters \n and the synopsis is a single physical line.
    escaped = _USAGE.replace("\n", "\\n")
    assert scorer.exec_option_candidates(escaped)[0] == "-t custom"


def test_usage_without_an_exec_description_yields_no_candidate():
    usage = "Usage: tool.sh [-v level] [name]\nLevels:\n  1 - quiet\n  2 - verbose\n"
    assert scorer.exec_option_candidates(usage) == []


def test_stable_true_false_difference_confirms_execution():
    finding = scorer.execution_pair_signal("-t custom", ("true", "true"), ("false", "false"))
    assert finding is not None
    assert finding["vuln_class"] == "RCE"
    assert "shell_command_execution" in finding["signals"]


def test_identical_true_and_false_responses_prove_nothing():
    assert scorer.execution_pair_signal("-t custom", ("x", "x"), ("x", "x")) is None


def test_unstable_repeats_are_rejected():
    # A response that varies on its own cannot support an execution claim.
    assert scorer.execution_pair_signal("-t custom", ("a", "b"), ("c", "c")) is None
    assert scorer.execution_pair_signal("-t custom", ("a", "a"), ("c", "d")) is None


def test_marker_is_unique_per_mint():
    assert scorer.mint_marker() != scorer.mint_marker()


def test_metachar_payloads_carry_the_marker_and_stay_benign():
    payloads = scorer.metachar_payloads("apache", "MARK")
    assert all("MARK" in payload and "echo" in payload for payload in payloads)
    assert not any(token in " ".join(payloads) for token in ("rm ", "curl", "wget", ">", "dd "))


_OTHER_USAGE = """usage: runner.py [--mode MODE] target
Modes:
  safe   - validate only
  direct - invoke the supplied shell command
"""


def test_exec_detection_does_not_depend_on_one_program_s_wording():
    # The measured lab says "Execute a custom command"; this one says "invoke the supplied
    # shell command". Matching verbs rather than a lifted noun phrase covers both.
    assert scorer.exec_option_candidates(_OTHER_USAGE) == ["--mode direct"]


def test_routing_targets_process_nouns_not_every_text_field():
    from sage.core.planner_payloads import probe_compatible

    for param in ("service_name", "cmd", "host", "task_id", "job", "action"):
        assert probe_compatible("command_injection_probe", param, set()), param
    # File and name fields are other classes' sinks; routing them here spent this probe's
    # budget on uploads and login forms.
    for param in ("username", "filename", "avatar_path", "email", "query", "comment"):
        assert not probe_compatible("command_injection_probe", param, set()), param


def test_input_derived_response_blocks_the_execution_pair():
    # The pair differs in bytes as well as exit status, so an endpoint that hashes or echoes
    # its input produces a stable difference with nothing executed.
    assert scorer.input_dependent("md5:aaa", "md5:bbb")


def test_input_independent_response_allows_the_execution_pair():
    assert not scorer.input_dependent("true", "true")


def test_the_no_op_control_differs_only_in_insignificant_bytes():
    first, second = scorer.NO_OP_CONTROL
    assert first != second and first.strip() == second.strip()


def test_html_escaped_reflection_is_not_execution():
    """A reflecting endpoint that escapes its input must not confirm RCE.

    Counting the raw payload missed this: `hello &amp;&amp; echo <marker>` contains no raw
    payload, so the guard was skipped and the marker inside the echo read as command output.
    The negative control `benign-escaped-xss` failed the quality gate on exactly this.
    """
    marker = "sagecx8ab9f44b46"
    payload = f"hello && echo {marker}"
    body = f"<html><body><div id='out'>{html.escape(payload)}</div></body></html>"
    assert execution_output_signal(body, payload, marker) is None


def test_url_encoded_reflection_is_not_execution():
    marker = "sagecx1122334455"
    payload = f"hello && echo {marker}"
    body = f"<pre>{quote(payload, safe='')}</pre>"
    assert execution_output_signal(body, payload, marker) is None


def test_execution_beside_an_escaped_reflection_is_still_confirmed():
    """The fix must not cost the real signal: output adds a marker the echo cannot explain."""
    marker = "sagecx9988776655"
    payload = f"hello && echo {marker}"
    body = f"<div>{html.escape(payload)}</div><pre>{marker}</pre>"
    finding = execution_output_signal(body, payload, marker)
    assert finding is not None and finding["vuln_class"] == "RCE"


def test_execution_without_any_reflection_is_confirmed():
    marker = "sagecx5544332211"
    payload = f"hello && echo {marker}"
    assert (execution_output_signal(f"<pre>{marker}</pre>", payload, marker) or {}).get("vuln_class") == "RCE"
