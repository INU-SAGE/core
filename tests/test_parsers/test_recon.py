from sage.parsers.recon.subfinder import parse as parse_subfinder


def test_subfinder_parse_empty():
    out = parse_subfinder("", "")
    assert out["observations"] == []
