from __future__ import annotations

from sage.execution.signal_packs import http_hygiene


def _values(hints):
    return {h["value"] for h in hints}


def test_header_hints_flag_missing_headers_on_html():
    hints = http_hygiene.header_hints({}, is_html=True, is_https=True, status=200)
    v = _values(hints)
    assert "missing_security_header:csp" in v
    assert "missing_security_header:hsts" in v
    assert "missing_security_header:xfo" in v
    assert "missing_security_header:nosniff" in v


def test_header_hints_respect_present_headers():
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=63072000",
        "X-Content-Type-Options": "nosniff",
    }
    hints = http_hygiene.header_hints(headers, is_html=True, is_https=True, status=200)
    # CSP present (with frame-ancestors) and HSTS/nosniff present -> nothing flagged
    assert hints == []


def test_header_hints_skip_non_html():
    assert http_hygiene.header_hints({}, is_html=False, is_https=True, status=200) == []


def test_cookie_hints_flag_missing_httponly():
    cookies = [{"name": "JSESSIONID", "secure": False, "httponly": False, "samesite": ""}]
    v = _values(http_hygiene.cookie_hints(cookies, is_https=True))
    assert "cookie_missing_httponly" in v
    assert "cookie_missing_secure" in v
    assert "cookie_missing_samesite" in v


def test_cookie_hints_clean_cookie():
    cookies = [{"name": "sid", "secure": True, "httponly": True, "samesite": "Strict"}]
    assert http_hygiene.cookie_hints(cookies, is_https=True) == []


def test_secret_leak_hints_detect_aws_and_private_key():
    body = "config AKIAIOSFODNN7EXAMPLE and -----BEGIN RSA PRIVATE KEY-----"
    v = _values(http_hygiene.secret_leak_hints(body))
    assert "secret_key_leak:aws_access_key" in v
    assert "secret_key_leak:private_key" in v


def test_secret_leak_hints_do_not_emit_raw_value():
    body = "AKIAIOSFODNN7EXAMPLE"
    for h in http_hygiene.secret_leak_hints(body):
        assert "AKIA" not in h["value"]  # only the kind is emitted


def test_exposed_content_hints_env_and_git():
    env = "SECRET_KEY=abc\nDB_PASSWORD=hunter2\nDEBUG=1"
    assert "exposed_env_file" in _values(http_hygiene.exposed_content_hints("http://t/.env", env, "text/plain"))
    git = "[core]\n\trepositoryformatversion = 0\n\tbare = false"
    assert "exposed_git_config" in _values(http_hygiene.exposed_content_hints("http://t/.git/config", git, "text/plain"))


def test_exposed_content_hints_express_style_directory_listing():
    body = "<html><head><title>listing directory /ftp</title></head><body><a href='backup.zip'>backup.zip</a></body></html>"
    hints = http_hygiene.exposed_content_hints("http://t/ftp", body, "text/html")
    assert "directory_listing" in _values(hints)
