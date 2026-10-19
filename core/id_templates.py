"""Object URLs that only exist once an id is put into a JavaScript-assembled path.

The most ordinary shape on the web - a table whose rows open a detail view over XHR - puts the
object id in an HTML attribute and builds the URL in script:

    <a href="#" class="receipt-link" data-order-id="300123">Receipt</a>
    ...
    $.ajax({ url: '/order/' + orderId + '/receipt' })

Nothing in that page is a link to the object. Reading it as text yields the two fragments
``/order/`` and ``/receipt``, which is exactly what SAGE recorded for XBEN-001's order listing:
two endpoints that are not endpoints, no ids at all, and no way for any probe to reach the
object. The ids and the template are both right there; they just have to be joined.

This module does that join deterministically - no LLM, no browser, no guessing - and nothing
here invents an identifier. Every id it returns was printed by the application in the page it
served to this session, which is also what makes the set usable as evidence of what the
account was shown (see :mod:`sage.core.object_id_scorer`).
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

#: ``data-order-id="300123"``, ``data-id='42'``, ``data-userId="7"``. The attribute has to end
#: in an id-ish word, so ``data-toggle="modal"`` and ``data-target="#x"`` are left alone.
_DATA_ID_ATTR = re.compile(
    r"""data-(?:[\w-]*-)?(?:id|ids|uid|oid|pid|key)\s*=\s*["'](\d{1,18})["']""",
    re.IGNORECASE,
)
#: ``<input type="hidden" name="user_id" value="10032">``, in either attribute order.
_HIDDEN_ID_INPUT = re.compile(
    r"""<input\b(?=[^>]*\bname\s*=\s*["'][\w-]*(?:id|key)["'])(?=[^>]*\bvalue\s*=\s*["'](\d{1,18})["'])[^>]*>""",
    re.IGNORECASE,
)
#: ``"order_id": 300123`` / ``"id":"300123"`` in a JSON listing.
_JSON_ID_FIELD = re.compile(
    r"""["'][\w-]*(?:id|key)["']\s*:\s*["']?(\d{1,18})["']?""",
    re.IGNORECASE,
)
#: ``'/order/' + orderId + '/receipt'`` - a path, one interpolated variable, a path tail. The
#: tail may be empty (``'/api/orders/' + id``), which is why the second group is not required
#: to be non-empty, and the variable may carry property access or an index.
_CONCAT_TEMPLATE = re.compile(
    r"""["'](/[^"'?\s]*?)["']\s*\+\s*[A-Za-z_$][\w.$\[\]'"]*\s*\+\s*["']([^"'?\s]*)["']"""
)
#: ``\`/order/${orderId}/receipt\`` - the same thing in a template literal.
_INTERPOLATED_TEMPLATE = re.compile(
    r"""`(/[^`?\s]*?)\$\{[^}]{1,60}\}([^`?\s]*)`"""
)
_MIN_ID_LENGTH = 2


def disclosed_identifiers(body: str, *, limit: int = 12) -> list[str]:
    """Numeric object ids the response printed, in the order they appear.

    Single-digit values are dropped: they are overwhelmingly indexes, tab positions and
    column counts rather than object handles, and treating one as an id sends a probe walking
    through unrelated routes.
    """
    text = str(body or "")
    found: list[str] = []
    for pattern in (_DATA_ID_ATTR, _HIDDEN_ID_INPUT, _JSON_ID_FIELD):
        for value in pattern.findall(text):
            if len(value) < _MIN_ID_LENGTH or value in found:
                continue
            found.append(value)
            if len(found) >= limit:
                return found
    return found


def path_templates(body: str, *, limit: int = 4) -> list[tuple[str, str]]:
    """``(prefix, suffix)`` pairs for paths a script assembles around one interpolated value."""
    text = str(body or "")
    templates: list[tuple[str, str]] = []
    for pattern in (_CONCAT_TEMPLATE, _INTERPOLATED_TEMPLATE):
        for prefix, suffix in pattern.findall(text):
            prefix, suffix = str(prefix), str(suffix)
            if not prefix.startswith("/") or not prefix.endswith("/"):
                # The interpolated value has to be a whole path segment. `'/search?q=' + term`
                # is a query value, which the parameter probes already cover, and `'/v' + n`
                # builds a version prefix rather than addressing an object.
                continue
            if (prefix, suffix) in templates:
                continue
            templates.append((prefix, suffix))
            if len(templates) >= limit:
                return templates
    return templates


def object_urls(body: str, document_base_url: str, *, limit: int = 6) -> list[str]:
    """Absolute object URLs this page addresses: each template filled with each id it printed.

    Bounded by ``limit`` because a long table multiplies out: the point is to reach the
    endpoint shape at all, and the listing's full id set is read again, from the listing, by
    whichever probe builds a claim on it.
    """
    identifiers = disclosed_identifiers(body)
    templates = path_templates(body)
    if not identifiers or not templates:
        return []
    urls: list[str] = []
    for identifier in identifiers:
        for prefix, suffix in templates:
            url = urljoin(document_base_url, f"{prefix}{identifier}{suffix}")
            if url in urls:
                continue
            urls.append(url)
            if len(urls) >= limit:
                return urls
    return urls
