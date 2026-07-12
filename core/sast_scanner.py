"""Lightweight source sink scanner (SAST-lite) for the ``--context`` repository channel.

Dynamic probing can only see what the HTTP response reveals; whole vulnerability classes —
DOM XSS, client-side template injection, code-exec and unsafe-deserialization sinks — live
in source that never surfaces at runtime (the KEPCO ``escape="false"`` DOM XSS is exactly
this). This module greps source for dangerous *sinks* and reports them as candidates.

It is deliberately conservative about certainty: a sink in source proves *reachability of a
dangerous API*, not exploitability (it may be sanitized or dead). So findings are emitted as
``suspected``/``likely`` — never ``confirmed`` — keeping the confirmed tier reserved for
proven impact. When a taint *source* (``location.hash``, ``$_GET`` …) sits on the same line,
confidence is nudged up.

Pure and line-oriented (so it can report file:line) for easy unit testing.
"""

from __future__ import annotations

import re
from typing import Any

# category -> short-name -> pattern. Categories map to vuln classes in ``core.confirmation``.
_SINKS: tuple[tuple[str, str, "re.Pattern[str]"], ...] = (
    # DOM XSS / client-side HTML injection sinks
    ("dom_xss", "innerHTML", re.compile(r"\.(?:inner|outer)HTML\s*=")),
    ("dom_xss", "document_write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("dom_xss", "insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("dom_xss", "jquery_html", re.compile(r"\$\([^)]*\)\.html\s*\(")),
    ("dom_xss", "dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("dom_xss", "vue_v_html", re.compile(r"v-html\s*=")),
    ("dom_xss", "angular_bypass", re.compile(r"bypassSecurityTrust\w*\s*\(")),
    # Unescaped template output
    ("template_unescaped", "escape_false", re.compile(r"""escape\s*=\s*["']false["']""")),
    ("template_unescaped", "jinja_safe", re.compile(r"\|\s*safe\b")),
    ("template_unescaped", "autoescape_off", re.compile(r"autoescape\s*(?:=\s*)?(?:false|off)", re.I)),
    ("template_unescaped", "triple_mustache", re.compile(r"\{\{\{")),
    # Code execution sinks
    ("code_exec", "eval", re.compile(r"\beval\s*\(")),
    ("code_exec", "new_function", re.compile(r"\bnew\s+Function\s*\(")),
    ("code_exec", "py_os_system", re.compile(r"\bos\.system\s*\(")),
    ("code_exec", "py_subprocess_shell", re.compile(r"subprocess\.\w+\([^)]*shell\s*=\s*True")),
    ("code_exec", "py_exec", re.compile(r"(?<![A-Za-z_])exec\s*\(")),
    ("code_exec", "node_child_process", re.compile(r"child_process\.(?:exec|execSync)\s*\(")),
    ("code_exec", "php_exec", re.compile(r"\b(?:system|passthru|shell_exec|popen|proc_open)\s*\(")),
    # Unsafe deserialization
    ("deserialization", "py_pickle", re.compile(r"\bpickle\.loads?\s*\(")),
    ("deserialization", "py_yaml_load", re.compile(r"\byaml\.load\s*\((?![^)]*Safe)")),
    ("deserialization", "php_unserialize", re.compile(r"\bunserialize\s*\(")),
    ("deserialization", "java_readObject", re.compile(r"\.readObject\s*\(")),
)

# Taint sources whose presence on the same line raises confidence.
_TAINT = re.compile(
    r"location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|referrer|cookie)"
    r"|window\.name|\$_(?:GET|POST|REQUEST|COOKIE)|req\.(?:query|params|body)"
    r"|request\.(?:GET|POST|args|form|values)|params\[",
    re.IGNORECASE,
)

_MAX_HINTS_PER_FILE = 40


def scan_source(text: str, rel_path: str) -> list[dict[str, Any]]:
    """Return ``source_hint`` observations for dangerous sinks found in ``text``.

    Each hint value is ``sink:<category>:<name>:<rel_path>:<line>`` so confirmation can group
    by category and the report can point at file:line. Confidence is bumped when a taint
    source appears on the same line.
    """
    hints: list[dict[str, Any]] = []
    seen: set[str] = set()
    for lineno, line in enumerate((text or "").splitlines(), start=1):
        if len(hints) >= _MAX_HINTS_PER_FILE:
            break
        tainted = bool(_TAINT.search(line))
        for category, name, pattern in _SINKS:
            if not pattern.search(line):
                continue
            value = f"sink:{category}:{name}:{rel_path}:{lineno}"
            if value in seen:
                continue
            seen.add(value)
            confidence = 0.5 if not tainted else 0.68
            hints.append({"type": "source_hint", "value": value, "confidence": confidence})
    return hints
