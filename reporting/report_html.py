from __future__ import annotations

from html import escape
import re

from sage.reporting.report_md import build_markdown_report


_INLINE_CODE = re.compile(r"`([^`]+)`")
_STRONG = re.compile(r"\*\*([^*]+)\*\*")


def _inline(text: str) -> str:
    rendered = escape(text, quote=True)
    rendered = _INLINE_CODE.sub(lambda match: f"<code>{match.group(1)}</code>", rendered)
    rendered = _STRONG.sub(lambda match: f"<strong>{match.group(1)}</strong>", rendered)
    return rendered


def _table(lines: list[str]) -> str:
    rows: list[list[str]] = []
    for line in lines:
        rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    if len(rows) < 2:
        return ""
    header = "".join(f"<th>{_inline(cell)}</th>" for cell in rows[0])
    body = []
    for row in rows[2:]:
        body.append("<tr>" + "".join(f"<td>{_inline(cell)}</td>" for cell in row) + "</tr>")
    return f"<div class=\"table-wrap\"><table><thead><tr>{header}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"


def _markdown_body(markdown: str) -> str:
    source = markdown.splitlines()
    output: list[str] = []
    index = 0
    list_open = False
    while index < len(source):
        line = source[index]
        if line.startswith("| ") and index + 1 < len(source) and source[index + 1].startswith("| ---"):
            if list_open:
                output.append("</ul>")
                list_open = False
            table_lines = [line, source[index + 1]]
            index += 2
            while index < len(source) and source[index].startswith("|"):
                table_lines.append(source[index])
                index += 1
            output.append(_table(table_lines))
            continue
        if line.startswith("### "):
            if list_open:
                output.append("</ul>")
                list_open = False
            output.append(f"<h3>{_inline(line[4:])}</h3>")
        elif line.startswith("## "):
            if list_open:
                output.append("</ul>")
                list_open = False
            output.append(f"<h2>{_inline(line[3:])}</h2>")
        elif line.startswith("# "):
            if list_open:
                output.append("</ul>")
                list_open = False
            output.append(f"<h1>{_inline(line[2:])}</h1>")
        elif line.startswith("- "):
            if not list_open:
                output.append("<ul>")
                list_open = True
            output.append(f"<li>{_inline(line[2:])}</li>")
        elif not line.strip():
            if list_open:
                output.append("</ul>")
                list_open = False
        else:
            if list_open:
                output.append("</ul>")
                list_open = False
            if line.startswith("**") and line.endswith("**"):
                output.append(f"<h4>{_inline(line)}</h4>")
            else:
                output.append(f"<p>{_inline(line)}</p>")
        index += 1
    if list_open:
        output.append("</ul>")
    return "\n".join(output)


def build_html_report(target: str, kg, evidence, candidates=None, report_md: str | None = None) -> str:
    markdown = report_md if report_md is not None else build_markdown_report(target, kg, evidence, candidates=candidates)
    body = _markdown_body(markdown)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SAGE Security Assessment</title>
  <style>
    :root {{ color-scheme: light; --ink:#18212f; --muted:#627083; --line:#dbe2ea; --panel:#f6f8fb; --accent:#146c94; --code:#eef3f7; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; color:var(--ink); background:#edf1f5; font:15px/1.65 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif; }}
    main {{ width:min(1120px,calc(100% - 32px)); margin:32px auto; padding:42px 48px 56px; background:white; border:1px solid var(--line); border-radius:14px; box-shadow:0 12px 36px rgba(24,33,47,.08); }}
    h1 {{ margin:0 0 24px; font-size:32px; letter-spacing:-.03em; }}
    h2 {{ margin:42px 0 14px; padding-bottom:8px; border-bottom:2px solid var(--line); font-size:21px; }}
    h3 {{ margin:30px 0 12px; padding:12px 16px; background:var(--panel); border-left:4px solid var(--accent); border-radius:6px; font-size:17px; }}
    h4 {{ margin:22px 0 8px; font-size:15px; }}
    p {{ margin:8px 0 14px; }}
    ul {{ margin:8px 0 18px; padding-left:22px; }}
    li {{ margin:4px 0; }}
    code {{ padding:2px 6px; border-radius:5px; background:var(--code); font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace; overflow-wrap:anywhere; }}
    .table-wrap {{ overflow-x:auto; margin:14px 0 24px; border:1px solid var(--line); border-radius:9px; }}
    table {{ width:100%; border-collapse:collapse; font-size:13px; }}
    th {{ background:var(--panel); color:#354356; text-align:left; font-weight:650; }}
    th,td {{ padding:10px 12px; border-bottom:1px solid var(--line); vertical-align:top; }}
    tbody tr:last-child td {{ border-bottom:0; }}
    tbody tr:hover {{ background:#fafcfe; }}
    @media (max-width:700px) {{ main {{ width:100%; margin:0; padding:26px 18px 40px; border:0; border-radius:0; }} h1 {{ font-size:26px; }} }}
    @media print {{ body {{ background:white; }} main {{ width:100%; margin:0; padding:0; border:0; box-shadow:none; }} h2,h3 {{ break-after:avoid; }} table {{ break-inside:avoid; }} }}
  </style>
</head>
<body><main>{body}</main></body>
</html>
"""
