from sage.core.deterministic import classify_endpoint, extract_endpoints_from_text, validation_requests_for_endpoint


def test_extract_endpoints_from_js_literals_and_fetch_calls():
    body = """
    fetch('/api/users?role=admin')
    const login = "/rest/user/login"
    axios.post("/upload/avatar")
    """

    endpoints = extract_endpoints_from_text(body, "http://example.com/app.js")

    assert "http://example.com/api/users?role=admin" in endpoints
    assert "http://example.com/rest/user/login" in endpoints
    assert "http://example.com/upload/avatar" in endpoints


def test_classify_endpoint_marks_auth_idor_and_upload_surfaces():
    auth = classify_endpoint("http://example.com/api/users/1")
    upload = classify_endpoint("http://example.com/upload/avatar")
    login = classify_endpoint("http://example.com/rest/user/login")

    assert "IDOR" in auth.vuln_classes
    assert upload.kind == "upload"
    assert "Upload" in upload.vuln_classes
    assert login.kind == "auth"
    assert "AuthN" in login.vuln_classes


def test_validation_requests_are_profile_aware():
    safe = validation_requests_for_endpoint("http://example.com/search?q=x", "http://example.com/", profile="safe")
    normal = validation_requests_for_endpoint("http://example.com/search?q=x", "http://example.com/", profile="normal")

    assert any(item.get("params", {}).get("q") == "SAGE_REFLECT_7x7" for item in safe)
    assert not any("' OR '1'='1" in str(item.get("params", {})) for item in safe)
    assert any("' OR '1'='1" in str(item.get("params", {})) for item in normal)
