"""Deterministic XXE oracles that need no secret and no out-of-band collaborator.

SAGE could confirm XXE only through :mod:`sage.execution.xxe_causal`, whose positive case
requires a challenge flag to appear in the response, or through ``oob_probe``, which needs a
collaborator callback. So an XML endpoint that parses external entities but returns nothing
secret stayed unconfirmed, and "did the parser resolve an entity" was never asked on its own.

Two graded oracles replace that, both benign and repeatable:

*Entity expansion.* A minted marker is declared as an internal entity and referenced in the
body. If the response carries the marker, the parser expanded a declared entity, which means
the DTD is processed. Two bodies with different markers rule out an endpoint that happens to
echo a fixed string, and a reference with no declaration gives the negative control.

*External entity resolution.* The same reference is pointed at a non-secret file that exists
and at a path that cannot, each sent twice. Nothing is read out of the response and no file
content is reported: a stable, repeatable difference between the two is itself the proof that
the parser dereferenced a ``file://`` URI, which is the vulnerability.

Pure and deterministic: no network, no LLM.
"""

from __future__ import annotations

import re
import secrets
from typing import Any

CONFIRMED = "confirmed"

# Paths that exist on a normal host, hold no secret, and whose content is irrelevant here -
# only whether resolving one changes the response. Several are tried because a single Linux
# path would make the oracle silently unanswerable on Windows or a distroless image, which
# would look like "not vulnerable" rather than "could not be asked".
EXISTING_FILE_URIS = (
    "file:///etc/hostname",
    "file:///etc/hosts",
    "file:///proc/self/status",
    "file:///C:/Windows/win.ini",
)

_ENTITY_NAME = "sagexxe"
_DOCTYPE_RE = re.compile(r"<!DOCTYPE\b[^>]*(?:\[[^\]]*\])?\s*>", re.IGNORECASE | re.DOTALL)
_FIRST_LEAF_RE = re.compile(r"<([A-Za-z_][\w.:-]*)\s*>([^<>]*)</\1\s*>")


# XML media types per RFC 7303 and the IANA registry: the two base types plus the `+xml`
# structured suffix, which covers application/soap+xml, image/svg+xml, application/xhtml+xml
# and anything else registered that way. Taken from the registry rather than from any target,
# so widening this is a standards question and not a per-application guess.
_XML_BASE_TYPES = ("application/xml", "text/xml")
_XML_SUFFIX = "+xml"
# File extensions whose registered type is an XML media type. Used only to choose what to
# upload through an upload field, never to decide that a field is interesting.
XML_FILE_EXTENSIONS = (".xml", ".svg", ".xsd", ".xsl", ".xslt", ".wsdl", ".rss", ".atom")

# Sent when no body was observed. Deliberately generic and schema-free: its job is to let the
# behavioural precondition ask "does this endpoint have an XML parser path at all", not to be
# accepted by any particular application's schema.
SYNTHETIC_XML = "<sageProbe><sageField>1</sageField></sageProbe>"
NON_XML_BODY = "sage-probe-not-xml"


def is_xml_media_type(value: str) -> bool:
    """True for an XML media type: the two base types or any `+xml` structured suffix."""
    media = str(value or "").split(";", 1)[0].strip().lower()
    if not media:
        return False
    return media in _XML_BASE_TYPES or media.endswith(_XML_SUFFIX)


def looks_like_xml(body: str) -> bool:
    """True when *body* is syntactically XML: an XML declaration or one balanced element.

    Looks at the shape of the content, never at the name of the field or parameter carrying
    it - a name check memorises one application's wording.
    """
    text = str(body or "").strip()
    if not text:
        return False
    if text.startswith("<?xml"):
        return True
    match = re.match(r"<([A-Za-z_][\w.:-]*)[^>]*>", text)
    if match is None:
        return False
    name = match.group(1)
    return text.rstrip().endswith(f"</{name}>") or text.rstrip().endswith("/>")


def xml_parser_reachable(xml_response: str, non_xml_response: str) -> bool:
    """Behavioural precondition: does this endpoint answer an XML body differently?

    Two requests to the same place, one carrying an XML document under an XML content type and
    one carrying a non-XML body. A difference means an XML parser sits on this path, which is
    the only precondition XXE actually has. Nothing about how the application is written or
    named is consulted, so this reaches a JS-delivered body, a plain form field and an upload
    alike. When it does not hold, no entity test is sent and the request budget is spared.
    """
    if xml_response is None or non_xml_response is None:
        return False
    return xml_response != non_xml_response


def mint_marker() -> str:
    """A marker the target cannot guess and that cannot occur by chance."""
    return f"sagexe{secrets.token_hex(5)}"


def _strip_doctype(xml: str) -> str:
    return _DOCTYPE_RE.sub("", xml or "", count=1)


def _root_name(xml: str) -> str:
    match = re.search(r"<([A-Za-z_][\w.:-]*)", _strip_doctype(xml))
    return match.group(1) if match else "root"


def build_entity_body(xml_template: str, *, declaration: str | None, reference: bool) -> str | None:
    """Put *declaration* in a DOCTYPE and swap the first leaf's text for the entity reference.

    Replacing a leaf's text — rather than appending an element — keeps the document the shape
    the application already accepts, so a rejection means the entity was refused rather than
    the schema.
    """
    body = _strip_doctype(xml_template or "").strip()
    if not body:
        return None
    leaf = _FIRST_LEAF_RE.search(body)
    if leaf is None:
        return None
    if reference:
        replacement = f"<{leaf.group(1)}>&{_ENTITY_NAME};</{leaf.group(1)}>"
        body = body[: leaf.start()] + replacement + body[leaf.end() :]
    prologue = ""
    if declaration is not None:
        prologue = f"<!DOCTYPE {_root_name(body)} [ {declaration} ]>\n"
    return prologue + body


def internal_entity_body(xml_template: str, marker: str) -> str | None:
    """A body declaring *marker* as an internal entity and referencing it."""
    return build_entity_body(
        xml_template,
        declaration=f'<!ENTITY {_ENTITY_NAME} "{marker}">',
        reference=True,
    )


def undeclared_entity_body(xml_template: str) -> str | None:
    """The same reference with no declaration: the negative control for expansion."""
    return build_entity_body(xml_template, declaration=None, reference=True)


def unreferenced_entity_body(xml_template: str, marker: str) -> str | None:
    """Declare the entity but never reference it: the reflection control.

    A parser has nothing to expand here, so *marker* can only reach the response by the
    endpoint echoing the document it was sent. This catches reflection whatever form it takes -
    HTML-escaped, URL-encoded, re-serialised - because it does not try to find the declaration
    text in the response. Counting the declaration only works while the response carries it
    verbatim: one measured ping page answers
    `Ping Result for &lt;!ENTITY sagexxe &#34;MARKER&#34;&gt;`, where the escaped declaration
    matches nothing and the marker appears to have been expanded.
    """
    return build_entity_body(
        xml_template,
        declaration=f'<!ENTITY {_ENTITY_NAME} "{marker}">',
        reference=False,
    )


def external_entity_body(xml_template: str, file_uri: str) -> str | None:
    """A body resolving the entity from *file_uri*."""
    return build_entity_body(
        xml_template,
        declaration=f'<!ENTITY {_ENTITY_NAME} SYSTEM "{file_uri}">',
        reference=True,
    )


def missing_file_uri() -> str:
    """A ``file://`` path that cannot exist on the target."""
    return f"file:///__sage_missing_{secrets.token_hex(8)}"


def entity_declaration(marker: str) -> str:
    """The exact internal-entity declaration text a body carries for *marker*."""
    return f'<!ENTITY {_ENTITY_NAME} "{marker}">'


def expansion_signal(
    first: tuple[str, str],
    second: tuple[str, str],
    undeclared_body: str,
    unreferenced_body: str,
) -> dict[str, Any] | None:
    """Confirm DTD entity expansion from two distinct markers, discounting reflection.

    ``first``/``second`` are ``(marker, response_body)`` pairs. An endpoint that echoes the
    document back returns the declaration too, marker included, so containment alone would
    confirm every reflecting XML endpoint. Expansion is claimed only when the marker appears
    more often than the declaration that carried it. Two distinct markers rule out a fixed
    echo, and the undeclared reference must yield neither.
    """
    (marker_a, body_a), (marker_b, body_b) = first, second
    if marker_a == marker_b:
        return None
    # Reflection control first: the entity was declared and never referenced, so nothing could
    # expand. A marker that still reaches the response means the endpoint echoes what it was
    # sent, in whatever encoding, and the comparison below cannot distinguish that from
    # expansion.
    if marker_a in unreferenced_body:
        return None
    for marker, body in ((marker_a, body_a), (marker_b, body_b)):
        if body.count(marker) <= body.count(entity_declaration(marker)):
            return None
    if marker_b in body_a or marker_a in body_b:
        return None
    if marker_a in undeclared_body or marker_b in undeclared_body:
        return None
    return {
        "vuln_class": "XmlEntityExpansion",
        "status": CONFIRMED,
        "confidence": 0.9,
        "rationale": (
            "Two XML bodies declaring different minted entities each returned their own "
            "marker beyond any echo of the declaration itself, and a reference with no "
            "declaration returned neither, proving the parser expands declared entities."
        ),
        "signals": ["dtd_processed", "internal_entity_expanded"],
        "source": "xxe",
    }


def _mask(body: str, *uris: str) -> str:
    """Blank out the entity declaration and the URIs so only the parser's output differs.

    The existing-file and missing-file requests necessarily carry different URI strings, so a
    reflecting endpoint returns different bodies without resolving anything. Masking the parts
    that differ by construction leaves the difference that only resolution can explain.
    """
    masked = body
    for uri in uris:
        if uri:
            masked = masked.replace(uri, "\x00URI\x00")
    return re.sub(
        rf"<!ENTITY\s+{_ENTITY_NAME}\s+SYSTEM\s+[^>]*>", "\x00DECL\x00", masked, flags=re.IGNORECASE
    )


def input_dependent(first_missing: str | None, second_missing: str | None) -> bool:
    """True when the response changes with the input bytes alone.

    Two entities both pointing at paths that cannot exist. Nothing the parser does can tell
    them apart, so a differing response means the endpoint derives its output from the input
    itself - echoing it, hashing it, measuring it. One measured login page replies
    ``Incorrect Vault Password: <md5 of the submitted value>``, which is stable on repeat and
    different for every body, and that passed the existing-versus-missing test without any XML
    parser being involved. Masking cannot remove a digest of the input, so the confound has to
    be detected rather than subtracted.
    """
    if first_missing is None or second_missing is None:
        return True
    return first_missing != second_missing


def external_resolution_signal(
    existing_bodies: tuple[str, str],
    missing_bodies: tuple[str, str],
    file_uri: str,
    missing_uri: str,
) -> dict[str, Any] | None:
    """Confirm external entity resolution from a stable existing-vs-missing file difference.

    Each body is sent twice. Matching repeats rule out an endpoint that simply varies. The two
    requests differ only in whether the referenced path exists — once the URIs themselves are
    masked out — so a remaining difference means the parser dereferenced the URI. No file
    content is inspected or reported.
    """
    existing_a, existing_b = existing_bodies
    missing_a, missing_b = missing_bodies
    if existing_a != existing_b or missing_a != missing_b:
        return None
    left = _mask(existing_a, file_uri, missing_uri)
    right = _mask(missing_a, file_uri, missing_uri)
    if left == right:
        return None
    return {
        "vuln_class": "XXE",
        "status": CONFIRMED,
        "confidence": 0.95,
        "rationale": (
            f"An external entity pointing at {file_uri} and one pointing at a path that cannot "
            "exist produced stable, repeatable responses that still differ once the URI text "
            "itself is masked out, proving the XML parser dereferences external file URIs."
        ),
        "signals": ["external_entity_resolved", "existing_vs_missing_file_control"],
        "source": "xxe",
    }
