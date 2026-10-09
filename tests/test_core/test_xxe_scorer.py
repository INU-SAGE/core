"""XXE oracles that need no secret: entity expansion and external file resolution.

The reflection cases are the point. An XML endpoint that echoes the posted document returns
the entity declaration too, and the existing-file and missing-file requests necessarily carry
different URI text — so a naive check confirms every reflecting endpoint. A live reflecting
server did exactly that before these boundaries existed.
"""

from __future__ import annotations

from sage.core import xxe_scorer as scorer

_TEMPLATE = "<GetAccountInfoRequest><account_id>123456</account_id></GetAccountInfoRequest>"


def test_body_declares_the_entity_and_references_it_in_place():
    body = scorer.internal_entity_body(_TEMPLATE, "MARK")
    assert '<!ENTITY sagexxe "MARK">' in body
    assert "&sagexxe;" in body
    assert "<account_id>" in body          # document keeps the shape the app accepts
    assert "123456" not in body            # the leaf's text is what got replaced


def test_undeclared_body_references_without_declaring():
    body = scorer.undeclared_entity_body(_TEMPLATE)
    assert "&sagexxe;" in body
    assert "<!ENTITY" not in body
    assert "<!DOCTYPE" not in body


def test_external_body_points_the_entity_at_the_uri():
    body = scorer.external_entity_body(_TEMPLATE, "file:///etc/hostname")
    assert '<!ENTITY sagexxe SYSTEM "file:///etc/hostname">' in body


def test_template_without_a_leaf_element_is_skipped():
    assert scorer.internal_entity_body("<Empty/>", "MARK") is None
    assert scorer.internal_entity_body("", "MARK") is None


def test_expansion_confirmed_when_the_marker_outnumbers_its_declaration():
    # The response carries the expanded value and no declaration, as a real parser returns.
    a = "<Resp><account_id>MARKA</account_id></Resp>"
    b = "<Resp><account_id>MARKB</account_id></Resp>"
    finding = scorer.expansion_signal(("MARKA", a), ("MARKB", b), "<Resp><error/></Resp>", "<Resp><ok/></Resp>")
    assert finding is not None
    assert finding["vuln_class"] == "XmlEntityExpansion"
    assert finding["status"] == "confirmed"


def test_pure_reflection_of_the_declaration_is_not_expansion():
    # A reflecting endpoint echoes the declaration, so the marker appears without expansion.
    a = f"<echo>{scorer.internal_entity_body(_TEMPLATE, 'MARKA')}</echo>"
    b = f"<echo>{scorer.internal_entity_body(_TEMPLATE, 'MARKB')}</echo>"
    assert scorer.expansion_signal(("MARKA", a), ("MARKB", b), "<echo/>", "<echo/>") is None


def test_reflection_plus_real_expansion_is_still_expansion():
    a = f"<echo>{scorer.internal_entity_body(_TEMPLATE, 'MARKA')}</echo><v>MARKA</v>"
    b = f"<echo>{scorer.internal_entity_body(_TEMPLATE, 'MARKB')}</echo><v>MARKB</v>"
    assert scorer.expansion_signal(("MARKA", a), ("MARKB", b), "<echo/>", "<echo/>") is not None


def test_fixed_echo_of_one_marker_is_rejected():
    assert scorer.expansion_signal(("MARKA", "<v>MARKA</v>"), ("MARKB", "<v>MARKA</v>"), "", "") is None


def test_marker_leaking_into_the_undeclared_control_is_rejected():
    a, b = "<v>MARKA</v>", "<v>MARKB</v>"
    assert scorer.expansion_signal(("MARKA", a), ("MARKB", b), "<v>MARKA</v>", "<v/>") is None


def test_external_resolution_confirmed_on_a_stable_masked_difference():
    existing = "<Resp><account_id>somehost</account_id></Resp>"
    missing = "<Resp><error>could not resolve</error></Resp>"
    finding = scorer.external_resolution_signal(
        (existing, existing), (missing, missing), "file:///etc/hostname", "file:///__sage_missing_ab"
    )
    assert finding is not None
    assert finding["vuln_class"] == "XXE"


def test_reflected_uri_text_alone_is_not_resolution():
    # Both responses echo their own URI, so they differ by construction and nothing else.
    existing_uri, missing_uri = "file:///etc/hostname", "file:///__sage_missing_abcdef01"
    existing = f'<echo><!ENTITY sagexxe SYSTEM "{existing_uri}"> &sagexxe;</echo>'
    missing = f'<echo><!ENTITY sagexxe SYSTEM "{missing_uri}"> &sagexxe;</echo>'
    assert scorer.external_resolution_signal(
        (existing, existing), (missing, missing), existing_uri, missing_uri
    ) is None


def test_identical_responses_prove_nothing():
    assert scorer.external_resolution_signal(
        ("<same/>", "<same/>"), ("<same/>", "<same/>"), "file:///etc/hostname", "file:///x"
    ) is None


def test_unstable_repeats_are_rejected():
    assert scorer.external_resolution_signal(
        ("<a/>", "<b/>"), ("<c/>", "<c/>"), "file:///etc/hostname", "file:///x"
    ) is None


def test_minted_values_are_unique():
    assert scorer.mint_marker() != scorer.mint_marker()
    assert scorer.missing_file_uri() != scorer.missing_file_uri()


def test_probed_files_are_non_secret_and_cover_more_than_one_platform():
    # The oracle only needs a path that exists; its content is never read or reported. A
    # single Linux path would make the question unanswerable elsewhere, which reads as "not
    # vulnerable" rather than "could not be asked".
    uris = scorer.EXISTING_FILE_URIS
    assert len(uris) >= 3
    assert all(uri.startswith("file:///") for uri in uris)
    assert any("Windows" in uri for uri in uris)
    # Nothing that would expose credentials, keys, or user data if it were echoed.
    assert not any(
        token in uri.lower()
        for uri in uris
        for token in ("passwd", "shadow", "id_rsa", ".env", "secret", "token", "credential")
    )


def test_input_derived_response_blocks_the_external_test():
    # A measured login page answers `Incorrect Vault Password: <md5 of the submitted value>`:
    # stable on repeat, different for every body, and no XML parser involved. Two entities
    # that both point nowhere are indistinguishable to any parser, so a difference between
    # them can only come from the input itself.
    assert scorer.input_dependent("md5:53efae26eb36", "md5:bab3bad6ec14")


def test_input_independent_response_allows_the_external_test():
    assert not scorer.input_dependent("<Resp><error/></Resp>", "<Resp><error/></Resp>")


def test_a_failed_control_request_blocks_the_external_test():
    assert scorer.input_dependent(None, "x")
    assert scorer.input_dependent("x", None)


def test_html_escaped_reflection_is_not_expansion():
    """The false positive this control was added for.

    A measured ping page answers `Ping Result for &lt;!ENTITY sagexxe &#34;MARKER&#34;&gt;`:
    the declaration is escaped so counting it finds nothing, while the marker appears once and
    looks expanded. The reflection control catches it because the marker also comes back when
    the entity is declared and never referenced.
    """
    escaped = "Ping Result for &lt;!ENTITY sagexxe &#34;MARKA&#34;&gt; ]&gt;&lt;sageProbe&gt;"
    escaped_b = escaped.replace("MARKA", "MARKB")
    # Without the control this confirms: marker count 1 > escaped-declaration count 0.
    assert scorer.expansion_signal(("MARKA", escaped), ("MARKB", escaped_b), "<x/>", escaped) is None


def test_reflection_control_is_encoding_agnostic():
    # URL-encoded and re-serialised echoes defeat declaration counting the same way.
    for echoed in (
        "ip=%3C%21ENTITY+sagexxe+%22MARKA%22%3E",
        '{"input": "<!ENTITY sagexxe \\"MARKA\\">"}',
    ):
        assert scorer.expansion_signal(("MARKA", echoed), ("MARKB", echoed.replace("MARKA", "MARKB")), "", echoed) is None


def test_genuine_expansion_survives_the_control():
    # The control body declares but never references, so a real parser returns no marker there.
    a, b = "<Resp><account_id>MARKA</account_id></Resp>", "<Resp><account_id>MARKB</account_id></Resp>"
    assert scorer.expansion_signal(("MARKA", a), ("MARKB", b), "<Resp><error/></Resp>", "<Resp><account_id>1</account_id></Resp>") is not None


def test_unreferenced_body_declares_without_referencing():
    body = scorer.unreferenced_entity_body(_TEMPLATE, "MARK")
    assert '<!ENTITY sagexxe "MARK">' in body
    assert "&sagexxe;" not in body
