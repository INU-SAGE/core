from sage.parsers.recon.subfinder import parse as parse_subfinder
from sage.parsers.recon.httpx import parse as parse_httpx


def test_subfinder_parse_empty():
    out = parse_subfinder("", "")
    assert out["observations"] == []


def test_httpx_parse_strips_ansi_sequences():
    out = parse_httpx("http://localhost [\x1b[32m200\x1b[0m]\n", "")

    assert out["observations"][0]["value"] == "http://localhost [200]"
    assert "\x1b" not in out["stdout"]
