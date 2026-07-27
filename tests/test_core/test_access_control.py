"""Anonymous broken-access-control detection: flags unauthenticated data on a privileged path,
stays silent on a login-gated admin panel."""

from __future__ import annotations

from sage.core.access_control import anonymous_access_signal
from sage.core.confirmation import confirm_findings
from sage.memory.evidence_store import EvidenceStore


def test_unauthenticated_admin_json_is_flagged():
    sig = anonymous_access_signal(
        "http://t/admin/users", 200,
        '[{"id":1,"email":"a@x.com"},{"id":2,"email":"b@x.com"}]', "application/json",
    )
    assert sig and sig["value"] == "unauthenticated_sensitive_api"


def test_login_gated_admin_panel_is_not_flagged():
    # /mng/* on the calibration lab: sensitive path, 200, but the body is a login form.
    body = '<html><title>Lecture Admin</title><form><input type="password" name="userPw"></form></html>' + "x" * 500
    assert anonymous_access_signal("http://t/mng/auth/admin/list", 200, body, "text/html") is None


def test_non_sensitive_path_is_not_flagged():
    assert anonymous_access_signal("http://t/main", 200, "<html>" + "x" * 500 + "</html>") is None


def test_401_403_on_sensitive_path_is_not_flagged():
    assert anonymous_access_signal("http://t/admin/list", 403, "Forbidden") is None
    assert anonymous_access_signal("http://t/admin/list", 401, "Unauthorized") is None


def test_sensitive_html_without_login_gate_surfaces_suspected_finding():
    ev = EvidenceStore()
    body = "<html><h1>Admin Console</h1><table>" + "<tr><td>user</td></tr>" * 30 + "</table></html>"
    obs = anonymous_access_signal("http://t/admin/dashboard", 200, body, "text/html")
    assert obs is not None
    ev.add(step={"tool": "http_request", "target": "http://t/admin/dashboard", "params": {}},
           result={"observations": [obs]}, observations=[obs])
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
    assert findings["BrokenAccessControl"]["status"] == "suspected"


def test_static_asset_named_admin_is_not_flagged():
    # Regression: sb-admin-2.js matched "admin" and was flagged as a sensitive endpoint.
    assert anonymous_access_signal("http://t/resources/dist/js/sb-admin-2.js", 200, "x" * 5000, "application/javascript") is None
    assert anonymous_access_signal("http://t/css/admin.css", 200, "y" * 5000, "text/css") is None
