from __future__ import annotations

from sage.reporting.report_md import build_markdown_report


def build_html_report(target: str, kg, evidence, candidates=None) -> str:
    md = build_markdown_report(target, kg, evidence, candidates=candidates)
    return f"<pre>\n{md}\n</pre>"
