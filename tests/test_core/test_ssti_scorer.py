from __future__ import annotations

from sage.core.ssti_scorer import ssti_payloads, ssti_signal


def test_payloads_cover_common_engines_and_carry_product():
    pairs = ssti_payloads(31, 33)
    payloads = [p for p, _ in pairs]
    assert "{{31*33}}" in payloads      # Jinja2/Twig
    assert "${31*33}" in payloads       # FreeMarker/EL
    assert "<%= 31*33 %>" in payloads   # ERB
    assert all(product == "1023" for _, product in pairs)


def test_signal_confirms_when_product_present_and_expression_absent():
    f = ssti_signal("<html>Hello 1023</html>", "{{31*33}}", "1023")
    assert f and f["vuln_class"] == "SSTI" and f["status"] == "confirmed"


def test_no_signal_when_expression_reflected_verbatim():
    # Reflected but not evaluated: the raw expression is echoed, product is not computed.
    assert ssti_signal("<html>Hello {{31*33}}</html>", "{{31*33}}", "1023") is None


def test_no_signal_when_product_absent():
    assert ssti_signal("<html>Hello world</html>", "{{31*33}}", "1023") is None
