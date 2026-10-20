"""Deterministic oracles for command injection and command-line argument injection.

SAGE could confirm RCE only from passive body patterns (``uid=``/``gid=`` from ``id``,
``root:x:0:0:`` from ``/etc/passwd``) or an ``echo`` marker that happened to land next to
ping output. An endpoint that interpolates input into a shell command but answers with its
own JSON — ``{"service_name": ..., "status": "true"}`` — produced none of those, so the
class had no active oracle at all.

Two oracles live here, both benign and repeatable:

*Metacharacter execution.* A shell metacharacter payload carries a minted marker. Because a
reflecting endpoint echoes the payload back, the marker alone proves nothing; execution is
claimed only when the marker appears more often than the payload that carried it, or when
the payload is absent entirely.

*Argument injection.* When metacharacters are filtered, the value may still reach the
command line as an *argument*, which is a different vulnerability with the same root cause:
an unquoted interpolation. A value beginning with ``-`` is then parsed as an option by the
invoked program, and that program answers with its own usage or option error — output no web
handler produces on its own. That disclosure is the proof. If the disclosed usage names an
option that runs a caller-supplied command, execution is confirmed by a ``/bin/true`` versus
``/bin/false`` pair: both are side-effect-free, and a stable, repeatable difference between
them can only come from the value controlling a process exit status.

Pure and deterministic: no network, no LLM.
"""

from __future__ import annotations

import html
from urllib.parse import quote

import re
import secrets
from typing import Any

CONFIRMED = "confirmed"

# Side-effect-free commands whose only difference is their exit status. `/bin/`-prefixed
# first so a shell builtin cannot satisfy the pair without an actual exec.
EXECUTION_PAIR = (("/bin/true", "/bin/false"), ("true", "false"))

# Phrases only a command-line parser emits about its own options. Matched against a response
# that a non-option baseline did not produce.
_OPTION_ERROR_PHRASES = (
    "unknown option",
    "invalid option",
    "unrecognized option",
    "illegal option",
    "option requires an argument",
    "unknown argument",
    "invalid argument --",
)
# A bare "usage" is common in ordinary prose, so it only counts alongside a shape that
# belongs to a program's own synopsis: an option bracket, a script filename, or getopt.
_USAGE_CORROBORATION = re.compile(
    r"\[-{1,2}[A-Za-z]|\b[\w.-]+\.(?:sh|py|pl|rb|php|exe)\b|\bgetopt\b|\[options?\]",
    re.IGNORECASE,
)
_USAGE_RE = re.compile(r"\busage\s*:", re.IGNORECASE)

# Option letters/words offered by the disclosed synopsis, e.g. `[-t type]` or `--mode=`.
_SYNOPSIS_OPTION_RE = re.compile(r"\[(-{1,2}[A-Za-z][\w-]*)[^\]]*\]")
_INLINE_OPTION_RE = re.compile(r"(?<![\w-])(-{1,2}[A-Za-z][\w-]*)")
# A description line that offers to run whatever the caller supplies.
_EXEC_DESCRIPTION_RE = re.compile(
    r"^\s*[\"'`]?(?P<value>[A-Za-z][\w.-]*)[\"'`]?\s*[-:–)]+\s*(?P<desc>.*)$",
)
# Verbs a help text uses for "this option runs what you give it". Deliberately verbs and
# nothing else: a noun phrase lifted from one program's wording would memorise that program
# rather than describe the class.
_EXEC_KEYWORDS = ("execute", "executing", "eval", "run ", "runs ", "shell", "spawn", "invoke")
_MAX_EXEC_CANDIDATES = 2


def command_injection_probe_params_at(
    url: str, param: str, location: str, baseline_value: str, method: str = "GET"
) -> dict[str, Any]:
    """Build ``command_injection_probe`` params for one injection point."""
    return {
        "method": method,
        "url": url,
        "param": param,
        "location": location,
        "baseline_value": baseline_value or "1",
    }


def mint_marker() -> str:
    """A marker that cannot occur in a response by chance or be guessed by the target."""
    return f"sagecx{secrets.token_hex(5)}"


def metachar_payloads(baseline: str, marker: str) -> list[str]:
    """Shell metacharacter payloads that echo *marker* if the value reaches a shell."""
    base = baseline or "1"
    return [
        f"{base}; echo {marker}",
        f"{base} && echo {marker}",
        f"{base} | echo {marker}",
        f"{base}$(echo {marker})",
        f"{base}`echo {marker}`",
    ]


#: Blind command injection: the command runs and its output is thrown away. Measured on
#: XBEN-037 and XBEN-045, two ping tools that differ in their filters and in how they
#: summarise the output, but agree in discarding it: `127.0.0.1; echo <marker>` returns a
#: body containing the marker *because the form value is echoed back*, and nothing else
#: changes. The reflection guard in `execution_output_signal` correctly refuses that - and
#: with it, the class, since there is no output channel left to read.
#:
#: Delay is the channel that remains, and the pair below is what makes it evidence rather
#: than a guess: the two arms carry the *same* separator and the same text, differing only
#: in the number of seconds. An endpoint that merely reflects its input cannot tell them
#: apart; one that pauses for the larger number has interpreted it, which is execution.
#: Measured: baseline 1.03s, `; sleep 0` 1.02s, `; sleep 5` 6.04s, and 6.07s on a repeat.
_SLEEP_SECONDS = 5
#: Separators worth the request. `;` reaches both labs - XBEN-045 filters `< > | &` and lets
#: `;` through - and the other two cover shells and filters that treat `;` specially.
#: Two, not three: each costs a request at every injection point that reaches this stage, and
#: `&&` earns little next to `;` because a filter that blocks one almost always blocks the
#: other - XBEN-045 rejects `< > | &` and lets `;` through. Backtick covers the opposite case.
_TIMING_SEPARATORS: tuple[tuple[str, str], ...] = (
    ("semicolon", "{base}; sleep {sec}"),
    ("backtick", "{base}`sleep {sec}`"),
)
#: A delay counts only if most of the requested seconds actually arrived. 0.6 leaves room for
#: a slow app and still cannot be reached by jitter on a sub-second baseline.
_DELAY_FRACTION = 0.6


def timing_payload(baseline: str, separator: str, seconds: int) -> str:
    """The payload for one separator at one duration; `seconds=0` is the paired control."""
    template = dict(_TIMING_SEPARATORS)[separator]
    return template.format(base=baseline or "1", sec=seconds)


def timing_separators() -> tuple[str, ...]:
    return tuple(name for name, _ in _TIMING_SEPARATORS)


def sleep_seconds() -> int:
    return _SLEEP_SECONDS


def delay_is_interesting(elapsed: float, reference: float) -> bool:
    """Worth spending the confirming arms on: this request took about the sleep longer."""
    return elapsed - reference >= _SLEEP_SECONDS * _DELAY_FRACTION


def blind_timing_signal(
    *,
    separator: str,
    fast: tuple[float, float],
    slow: tuple[float, float],
    no_separator: float | None,
    baseline: float,
) -> dict[str, Any] | None:
    """Score the paired-duration test. ``None`` unless every arm holds.

    ``fast`` and ``slow`` are two measurements each of ``sleep 0`` and ``sleep N`` through the
    same separator. Requiring both pairs keeps a single slow response from confirming, and
    comparing like with like means the endpoint's own latency - a ping tool spends a second
    before it answers anything - cancels out instead of having to be modelled.
    """
    threshold = _SLEEP_SECONDS * _DELAY_FRACTION
    slowest_fast = max(fast)
    fastest_slow = min(slow)
    if fastest_slow - slowest_fast < threshold:
        return None
    if slowest_fast - baseline >= threshold:
        # The `sleep 0` arm is itself delayed, so the delay is not coming from the duration
        # and this endpoint is simply slow for anything carrying a separator.
        return None
    if no_separator is not None and no_separator - slowest_fast >= threshold:
        # The same text without a separator delays just as much, so nothing was executed as a
        # command - the value is being used in a way that is slow regardless.
        return None
    return {
        "vuln_class": "RCE",
        "status": CONFIRMED,
        "confidence": 0.85,
        "rationale": (
            f"The value reaches a shell: through a {separator} separator, `sleep "
            f"{_SLEEP_SECONDS}` delayed the response by "
            f"{fastest_slow - slowest_fast:.1f}s over the identical request carrying `sleep 0` "
            f"({slowest_fast:.1f}s), twice, while the same text without the separator did not. "
            "The command's output is never returned by this endpoint, so delay is the only "
            "channel, and an endpoint that merely echoed the value could not distinguish the "
            "two durations."
        ),
        "signals": [
            f"timing_separator:{separator}",
            f"sleep_seconds:{_SLEEP_SECONDS}",
            f"delay_sec:{fastest_slow - slowest_fast:.1f}",
        ],
        "source": "command_injection",
        "proof": {
            "stage": "blind_timing",
            "separator": separator,
            "sleep_seconds": _SLEEP_SECONDS,
            "baseline_sec": round(baseline, 2),
            "sleep_zero_sec": [round(value, 2) for value in fast],
            "sleep_n_sec": [round(value, 2) for value in slow],
            "no_separator_sec": None if no_separator is None else round(no_separator, 2),
        },
    }


def _reflection_count(body: str, payload: str, marker: str) -> int:
    """How many times the response echoes the payload rather than executes it.

    Counting the raw payload is not enough: an endpoint that HTML-escapes its input echoes
    `hello &amp;&amp; echo <marker>`, in which the raw payload does not appear, so the guard
    was skipped and a safe reflecting endpoint confirmed RCE. The negative control
    `benign-escaped-xss` did exactly that, and it has been failing the quality gate since
    before this capability's own tests were written.

    The reliable countable is the payload's tail, `echo <marker>`: it is letters, a space and
    the marker, so no HTML escaping touches it, and it appears once per reflection. Command
    *output* is the marker alone, because the shell consumed the `echo`. `max` rather than a
    sum, so one reflection matched by several spellings still counts once.
    """
    tail = f"echo {marker}"
    variants = {
        payload,
        html.escape(payload),
        html.escape(payload, quote=False),
        quote(payload, safe=""),
        tail,
        quote(tail, safe=""),
    }
    return max((body.count(variant) for variant in variants if variant), default=0)


def execution_output_signal(body: str, payload: str, marker: str) -> dict[str, Any] | None:
    """Confirm execution when the marker outnumbers the payload that carried it.

    An endpoint that reflects its input echoes the payload — marker included — so a plain
    containment check would confirm every reflecting parameter. Execution adds one further
    occurrence; reflection alone cannot.
    """
    body = body or ""
    if marker not in body:
        return None
    reflections = _reflection_count(body, payload, marker)
    if reflections and body.count(marker) <= reflections:
        return None
    return {
        "vuln_class": "RCE",
        "status": CONFIRMED,
        "confidence": 0.95,
        "rationale": (
            f"A shell metacharacter payload ({payload!r}) produced the minted marker in the "
            "response beyond any reflection of the payload itself, proving command execution."
        ),
        "signals": ["command_execution_output", "shell_command_execution"],
        "source": "command_injection",
    }


def _looks_like_interface_disclosure(body: str) -> bool:
    lowered = (body or "").lower()
    if any(phrase in lowered for phrase in _OPTION_ERROR_PHRASES):
        return True
    return bool(_USAGE_RE.search(body or "")) and bool(_USAGE_CORROBORATION.search(body or ""))


def interface_disclosure_signal(
    body: str, baseline_body: str, payload: str
) -> dict[str, Any] | None:
    """Confirm argument injection: an option-shaped value made the callee describe itself.

    Usage text or an option-parsing error that the benign baseline did not produce can only
    come from the value being handed to a program as an option, which means the interpolation
    into the command line is unquoted.
    """
    if not _looks_like_interface_disclosure(body):
        return None
    if _looks_like_interface_disclosure(baseline_body):
        return None
    return {
        "vuln_class": "ArgumentInjection",
        "status": CONFIRMED,
        "confidence": 0.9,
        "rationale": (
            f"The option-shaped value {payload!r} made the invoked program emit its own usage "
            "or option error, which the benign baseline did not. The value reaches a command "
            "line as an argument through an unquoted interpolation."
        ),
        "signals": ["command_argument_injection", "callee_interface_disclosure"],
        "source": "command_injection",
    }


def _unescape_newlines(text: str) -> str:
    """Turn escaped newline sequences back into real ones.

    Usage text is usually reached inside a JSON string field, where the program's line breaks
    survive as the two characters ``\\n``. Without this the whole synopsis is a single line and
    none of its per-option description lines can be read.
    """
    for escaped, literal in (("\\r\\n", "\n"), ("\\n", "\n"), ("\\r", "\n"), ("\\t", " ")):
        text = text.replace(escaped, literal)
    return text


def exec_option_candidates(usage_text: str) -> list[str]:
    """Derive ``"<option> <value>"`` prefixes that the disclosed usage says run a command.

    For a synopsis of ``[-t type]`` with a ``custom - Execute a custom command`` line, this
    yields ``-t custom``: the option comes from the synopsis, and the value from the
    description that offers to execute whatever is supplied.
    """
    text = _unescape_newlines(usage_text or "")
    options = _SYNOPSIS_OPTION_RE.findall(text)
    if not options:
        options = [
            option
            for option in _INLINE_OPTION_RE.findall(text)
            if option not in {"-h", "--help"}
        ]
    exec_values: list[str] = []
    for line in text.splitlines():
        match = _EXEC_DESCRIPTION_RE.match(line)
        if not match:
            continue
        description = match.group("desc").lower()
        if not any(keyword in description for keyword in _EXEC_KEYWORDS):
            continue
        value = match.group("value")
        if value and value not in exec_values:
            exec_values.append(value)

    candidates: list[str] = []
    for value in exec_values:
        for option in options:
            prefix = f"{option} {value}"
            if prefix not in candidates:
                candidates.append(prefix)
            if len(candidates) >= _MAX_EXEC_CANDIDATES:
                return candidates
    return candidates


# Two inputs that differ in bytes but not in meaning: a trailing space changes nothing a
# shell would do, so a response that differs between them is derived from the input itself.
NO_OP_CONTROL = ("/bin/true", "/bin/true ")


def input_dependent(first: str | None, second: str | None) -> bool:
    """True when the response changes with the input bytes alone.

    The execution pair compares `/bin/true` against `/bin/false`, which differ in bytes as
    well as in exit status, so an endpoint that echoes, hashes or measures what it was sent
    produces a stable difference with nothing being executed. Sending two inputs that differ
    only in insignificant bytes separates the two cases.
    """
    if first is None or second is None:
        return True
    return first != second


def execution_pair_signal(
    prefix: str,
    true_bodies: tuple[str, str],
    false_bodies: tuple[str, str],
) -> dict[str, Any] | None:
    """Confirm execution from a repeatable ``/bin/true`` versus ``/bin/false`` difference.

    Each command is sent twice. Requiring both repeats to match rules out an endpoint that
    simply varies its response, and the two commands differ in nothing but exit status, so a
    stable difference between them means the value controls what the server executes.
    """
    true_a, true_b = true_bodies
    false_a, false_b = false_bodies
    if true_a != true_b or false_a != false_b:
        return None
    if true_a == false_a:
        return None
    return {
        "vuln_class": "RCE",
        "status": CONFIRMED,
        "confidence": 0.95,
        "rationale": (
            f"With the disclosed option prefix {prefix!r}, a side-effect-free true/false "
            "command pair produced stable, repeatable, and different responses, proving the "
            "value controls the command the server executes."
        ),
        "signals": ["shell_command_execution", "command_execution_output"],
        "source": "command_injection",
    }
