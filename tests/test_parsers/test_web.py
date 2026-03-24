from sage.parsers.web.dalfox import parse as parse_dalfox
from sage.parsers.web.ffuf import parse as parse_ffuf
from sage.parsers.web.sqlmap import parse as parse_sqlmap
from sage.parsers.web.tplmap import parse as parse_tplmap
from sage.parsers.api.inql import parse as parse_inql
from sage.parsers.api.clairvoyance import parse as parse_clairvoyance
from sage.parsers.infra.testssl import parse as parse_testssl


def test_sqlmap_parse_ignores_not_injectable_results():
    out = parse_sqlmap(
        "[INFO] target URL content is stable\n"
        "[ERROR] all tested parameters do not appear to be injectable.",
        "",
    )
    assert out["observations"] == []


def test_sqlmap_parse_detects_positive_findings():
    out = parse_sqlmap(
        "[INFO] GET parameter 'id' is vulnerable. Parameter 'id' is injectable",
        "",
    )
    assert out["observations"] == [{"type": "vuln", "value": "sqli", "confidence": 0.9}]


def test_dalfox_parse_requires_positive_signal():
    out = parse_dalfox("[I] scanning for XSS", "")
    assert out["observations"] == []
    out = parse_dalfox("[POC][V] Reflected XSS payload found", "")
    assert out["observations"] == [{"type": "vuln", "value": "xss", "confidence": 0.7}]


def test_tplmap_parse_requires_positive_signal():
    out = parse_tplmap("tplmap banner only", "")
    assert out["observations"] == []
    out = parse_tplmap("Server-Side Template Injection confirmed", "")
    assert out["observations"] == [{"type": "vuln", "value": "ssti", "confidence": 0.85}]


def test_ffuf_parse_extracts_path():
    out = parse_ffuf("admin [Status: 200, Size: 123, Words: 5, Lines: 1]", "")
    assert out["observations"] == [{"type": "endpoint", "value": "admin", "confidence": 0.65}]


def test_inql_parse_detects_graphql_and_controls():
    out = parse_inql("GraphQL introspection is disabled", "")
    assert {"type": "api_finding", "value": "graphql", "confidence": 0.7} in out["observations"]
    assert {"type": "security_control", "value": "graphql_introspection_disabled", "confidence": 0.8} in out["observations"]


def test_clairvoyance_parse_filters_noise():
    out = parse_clairvoyance("banner line\nType Query\nField user", "")
    assert len(out["observations"]) == 2


def test_testssl_parse_detects_tls_signal():
    out = parse_testssl("TLS 1.3 offered\nVULNERABLE to something", "")
    assert {"type": "service", "value": "tls13_supported", "confidence": 0.65} in out["observations"]
    assert {"type": "finding", "value": "tls_issue", "confidence": 0.7} in out["observations"]
