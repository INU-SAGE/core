from __future__ import annotations

from html import escape
import re

from sage.reporting.report_md import build_markdown_report


_INLINE_CODE = re.compile(r"`([^`]+)`")
_STRONG = re.compile(r"\*\*([^*]+)\*\*")

#: The report's own header bullets, which `report_md` emits in a fixed order directly under the
#: title. They are parsed out and rendered as a summary band instead of a plain list: every
#: number a reader wants first - how much was proven, how much is only suspected, what it cost
#: to look - is already computed there, and a bullet list is the one shape that makes none of
#: it findable. Nothing here invents a figure; a bullet that is absent simply has no card.
_HEADER_BULLET = re.compile(r"^- ([A-Z][^:]{2,40}): (.+)$")

#: Words the deterministic layer uses for status and severity. Rendered as badges only when a
#: cell holds nothing else, so a sentence that happens to contain "high" is left alone.
_STATUS_TOKENS = {"confirmed", "likely", "suspected", "candidate", "unverified"}
_SEVERITY_TOKENS = {"critical", "high", "medium", "low", "info", "informational"}


def _inline(text: str) -> str:
    rendered = escape(text, quote=True)
    rendered = _INLINE_CODE.sub(lambda match: f"<code>{match.group(1)}</code>", rendered)
    rendered = _STRONG.sub(lambda match: f"<strong>{match.group(1)}</strong>", rendered)
    return rendered


def _strip_markup(text: str) -> str:
    return text.replace("`", "").replace("*", "").strip()


def _cell(text: str) -> str:
    """A table cell, badged when it holds exactly one status or severity word."""
    bare = _strip_markup(text).lower()
    if bare in _STATUS_TOKENS:
        return f'<td><span class="badge s-{bare}">{escape(bare)}</span></td>'
    if bare in _SEVERITY_TOKENS:
        return f'<td><span class="badge v-{bare}">{escape(bare)}</span></td>'
    return f"<td>{_inline(text)}</td>"


def _table(lines: list[str]) -> str:
    rows: list[list[str]] = []
    for line in lines:
        rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    if len(rows) < 2:
        return ""
    header = "".join(f"<th>{_inline(cell)}</th>" for cell in rows[0])
    body = []
    for row in rows[2:]:
        body.append("<tr>" + "".join(_cell(cell) for cell in row) + "</tr>")
    return f"<div class=\"table-wrap\"><table><thead><tr>{header}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"


def _split_header(markdown: str) -> tuple[str, dict[str, str], str]:
    """Return the title, the header bullets as a mapping, and the rest of the document."""
    lines = markdown.splitlines()
    title = "SAGE Security Assessment"
    index = 0
    if index < len(lines) and lines[index].startswith("# "):
        title = _strip_markup(lines[index][2:])
        index += 1
    while index < len(lines) and not lines[index].strip():
        index += 1
    fields: dict[str, str] = {}
    while index < len(lines):
        match = _HEADER_BULLET.match(lines[index])
        if not match:
            break
        fields[match.group(1).strip()] = match.group(2).strip()
        index += 1
    return title, fields, "\n".join(lines[index:])


_COUNT = re.compile(r"(\d+)\s+(confirmed|likely|suspected)")


def _summary(title: str, fields: dict[str, str]) -> str:
    """The band above the document: what was proven, how sure, and against what."""
    risk = _strip_markup(fields.get("Overall risk", ""))
    target = _strip_markup(fields.get("Target", ""))
    generated = _strip_markup(fields.get("Generated", ""))

    counts: dict[str, int] = {}
    for value, name in _COUNT.findall(fields.get("Root-cause findings", "")):
        counts[name] = int(value)

    cards: list[tuple[str, str, str]] = []
    for name, tone in (("confirmed", "s-confirmed"), ("likely", "s-likely"), ("suspected", "s-suspected")):
        if name in counts:
            cards.append((str(counts[name]), name, tone))
    for label, key in (("impact evidence", "Confirmed impact evidence"), ("candidate surfaces", "Candidate surfaces")):
        if key in fields:
            cards.append((_strip_markup(fields[key]), label, "neutral"))

    meta = []
    if target:
        meta.append(f'<span class="meta-item">Target <code>{escape(target)}</code></span>')
    if generated:
        meta.append(f'<span class="meta-item">Generated <code>{escape(generated)}</code></span>')

    risk_badge = ""
    if risk:
        risk_badge = f'<span class="risk v-{escape(risk.lower())}">{escape(risk)}</span>'

    card_html = "".join(
        f'<div class="card {tone}"><div class="card-n">{escape(number)}</div>'
        f'<div class="card-l">{escape(label)}</div></div>'
        for number, label, tone in cards
    )

    # A proportion bar only when there is something to proportion. Confirmed first, because the
    # claim this report makes is about what was confirmed; the rest is context for a reviewer.
    bar = ""
    total = sum(counts.values())
    if total:
        segments = "".join(
            f'<span class="seg s-{name}" style="width:{counts[name] / total * 100:.1f}%" '
            f'title="{counts[name]} {name}"></span>'
            for name in ("confirmed", "likely", "suspected")
            if counts.get(name)
        )
        bar = f'<div class="bar" role="img" aria-label="finding status proportions">{segments}</div>'

    leftover = "".join(
        f'<div class="extra"><span>{_inline(key)}</span><span>{_inline(value)}</span></div>'
        for key, value in fields.items()
        if key not in {"Target", "Generated", "Overall risk", "Root-cause findings",
                       "Confirmed impact evidence", "Candidate surfaces"}
    )

    return (
        f'<header class="hero"><div class="hero-top"><h1>{escape(title)}</h1>{risk_badge}</div>'
        f'<div class="meta">{"".join(meta)}</div>'
        f'<div class="cards">{card_html}</div>{bar}{leftover}</header>'
    )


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
            heading = _inline(line[3:])
            output.append(f'<h2 id="{_slug(line[3:])}">{heading}</h2>')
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


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", _strip_markup(text).lower()).strip("-") or "section"


def _nav(markdown: str) -> str:
    """Section links, so a reviewer can get to Limitations without scrolling past the proof."""
    sections = [line[3:] for line in markdown.splitlines() if line.startswith("## ")]
    if len(sections) < 3:
        return ""
    items = "".join(
        f'<a href="#{_slug(section)}">{_inline(section)}</a>' for section in sections
    )
    return f'<nav class="toc" aria-label="sections">{items}</nav>'


_CSS = """
:root{color-scheme:light dark;--ink:#16202e;--muted:#5d6b7e;--line:#dde4ec;--panel:#f5f8fb;
--accent:#0f6d94;--code:#eef3f7;--page:#eef2f6;--card:#ffffff;
--ok:#1b7f5a;--warn:#9a6508;--info:#4a5668;--bad:#b3341f;--crit:#8b1a1a}
@media (prefers-color-scheme:dark){:root{--ink:#e7edf5;--muted:#9aa8ba;--line:#2a3543;
--panel:#182230;--accent:#4cb3d9;--code:#1b2634;--page:#0e151e;--card:#141d28;
--ok:#4cc38a;--warn:#e0a63a;--info:#9aa8ba;--bad:#f08268;--crit:#ff6b6b}}
*{box-sizing:border-box}
body{margin:0;color:var(--ink);background:var(--page);
font:15px/1.65 Inter,ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{width:min(1120px,calc(100% - 32px));margin:32px auto;padding:0 0 56px;background:var(--card);
border:1px solid var(--line);border-radius:16px;box-shadow:0 14px 40px rgba(10,18,30,.10);overflow:hidden}
.hero{padding:34px 48px 28px;background:linear-gradient(180deg,var(--panel),transparent);
border-bottom:1px solid var(--line)}
.hero-top{display:flex;align-items:center;gap:16px;flex-wrap:wrap}
h1{margin:0;font-size:29px;letter-spacing:-.03em;flex:1 1 auto}
.risk{padding:6px 14px;border-radius:999px;font-size:13px;font-weight:700;letter-spacing:.04em;
text-transform:uppercase;color:#fff;background:var(--info);white-space:nowrap}
.risk.v-critical{background:var(--crit)}.risk.v-high{background:var(--bad)}
.risk.v-medium{background:var(--warn)}.risk.v-low,.risk.v-informational,.risk.v-info{background:var(--info)}
.meta{margin:14px 0 0;display:flex;gap:18px;flex-wrap:wrap;font-size:13px;color:var(--muted)}
.meta-item code{background:transparent;padding:0;color:var(--ink)}
.cards{margin:22px 0 0;display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(128px,1fr))}
.card{padding:14px 16px;background:var(--card);border:1px solid var(--line);border-left-width:4px;border-radius:10px}
.card-n{font-size:26px;font-weight:700;line-height:1.1;letter-spacing:-.02em}
.card-l{margin-top:2px;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.card.s-confirmed{border-left-color:var(--ok)}.card.s-likely{border-left-color:var(--warn)}
.card.s-suspected{border-left-color:var(--info)}.card.neutral{border-left-color:var(--line)}
.bar{margin:18px 0 0;display:flex;height:7px;border-radius:999px;overflow:hidden;background:var(--line)}
.seg{display:block;height:100%}
.seg.s-confirmed{background:var(--ok)}.seg.s-likely{background:var(--warn)}.seg.s-suspected{background:var(--info)}
.extra{margin-top:10px;display:flex;gap:10px;font-size:13px;color:var(--muted)}
.toc{padding:14px 48px;display:flex;gap:8px;flex-wrap:wrap;border-bottom:1px solid var(--line);
background:var(--card);position:sticky;top:0;z-index:5}
.toc a{padding:5px 11px;border:1px solid var(--line);border-radius:999px;font-size:12.5px;
color:var(--muted);text-decoration:none}
.toc a:hover{color:var(--accent);border-color:var(--accent)}
.doc{padding:8px 48px 0}
h2{margin:40px 0 14px;padding-bottom:8px;border-bottom:2px solid var(--line);font-size:21px;
letter-spacing:-.02em;scroll-margin-top:62px}
h3{margin:28px 0 12px;padding:12px 16px;background:var(--panel);border-left:4px solid var(--accent);
border-radius:8px;font-size:17px}
h4{margin:22px 0 8px;font-size:15px}
p{margin:8px 0 14px}
ul{margin:8px 0 18px;padding-left:22px}
li{margin:4px 0}
code{padding:2px 6px;border-radius:5px;background:var(--code);
font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;overflow-wrap:anywhere}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11.5px;font-weight:650;
letter-spacing:.03em;text-transform:uppercase;white-space:nowrap;border:1px solid transparent}
.badge.s-confirmed{color:var(--ok);border-color:var(--ok)}
.badge.s-likely{color:var(--warn);border-color:var(--warn)}
.badge.s-suspected,.badge.s-candidate,.badge.s-unverified{color:var(--info);border-color:var(--line)}
.badge.v-critical{color:var(--crit);border-color:var(--crit)}
.badge.v-high{color:var(--bad);border-color:var(--bad)}
.badge.v-medium{color:var(--warn);border-color:var(--warn)}
.badge.v-low,.badge.v-info,.badge.v-informational{color:var(--info);border-color:var(--line)}
.table-wrap{overflow-x:auto;margin:14px 0 24px;border:1px solid var(--line);border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{background:var(--panel);color:var(--muted);text-align:left;font-weight:650;
text-transform:uppercase;letter-spacing:.05em;font-size:11.5px}
th,td{padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr:last-child td{border-bottom:0}
tbody tr:hover{background:var(--panel)}
@media (max-width:760px){main{width:100%;margin:0;border:0;border-radius:0}
.hero,.toc,.doc{padding-left:18px;padding-right:18px}h1{font-size:24px}.toc{position:static}}
@media print{body{background:#fff}main{width:100%;margin:0;border:0;box-shadow:none}
.toc{display:none}h2,h3{break-after:avoid}table,.card{break-inside:avoid}}
"""


def build_html_report(target: str, kg, evidence, candidates=None, report_md: str | None = None) -> str:
    markdown = report_md if report_md is not None else build_markdown_report(target, kg, evidence, candidates=candidates)
    title, fields, rest = _split_header(markdown)
    summary = _summary(title, fields) if fields else f"<header class=\"hero\"><h1>{escape(title)}</h1></header>"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{escape(title)}</title>
  <style>{_CSS}</style>
</head>
<body><main>{summary}{_nav(rest)}<div class="doc">{_markdown_body(rest)}</div></main></body>
</html>
"""
