from sage.core.planner import AdaptivePlannerSelfCorrection
import json
import shlex


def test_self_correction_generates_fallback_steps():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "dalfox", "target": "http://example.com", "params": {}}
    result = {"exit_code": 1}
    next_steps = planner.self_correct(step, result)
    assert any(item["tool"] == "xsstrike" for item in next_steps)


def test_self_correction_revisits_discovered_endpoints():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login"},
        {"type": "endpoint", "value": "http://example.com/graphql"},
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    assert any(item["tool"] == "http_request" and item["params"].get("url") == "http://example.com/login" for item in next_steps)
    assert any(item["tool"] == "http_request" and item["params"].get("url") == "http://example.com/graphql" for item in next_steps)


def test_self_correction_failure_falls_back_to_http_request():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "xsstrike", "target": "http://example.com/xss", "params": {}}
    result = {"exit_code": 1}

    next_steps = planner.self_correct(step, result, observations=[])

    assert any(item["tool"] == "http_request" and item["params"].get("url") == "http://example.com/xss" for item in next_steps)


def test_self_correction_prefers_llm_steps_over_heuristic_followups(monkeypatch):
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)

    class _StubLLM:
        def generate_json(self, system_prompt: str, user_prompt: str):
            return {
                "rationale": "Use external tools after basic follow-up.",
                "next_steps": [{"tool": "whatweb", "target": "web", "params": {}}],
            }

    planner = AdaptivePlannerSelfCorrection(llm=_StubLLM())
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login"},
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    assert [item["tool"] for item in next_steps] == ["whatweb"]


def test_self_correction_keeps_default_login_attempt_when_llm_suggests_other_work(monkeypatch):
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)

    class _StubLLM:
        def generate_json(self, system_prompt: str, user_prompt: str):
            return {"rationale": "Inspect the login page.", "next_steps": [{"tool": "whatweb", "target": "web", "params": {}}]}

    planner = AdaptivePlannerSelfCorrection(llm=_StubLLM())
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "url": "http://example.com/login"}}
    observations = [{"type": "form", "value": "{\"action\": \"http://example.com/login\", \"method\": \"POST\", \"fields\": [\"username\", \"password\"], \"source_url\": \"http://example.com/login\"}"}]

    next_steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="quick", instruction="authorized wargame SSTI", force=True,
    )

    form_fields = [item["params"]["fields"] for item in next_steps if item["tool"] == "form_submit"]
    assert {"username": "user", "password": "user"} in form_fields


def test_serialized_upload_form_keeps_safe_malformed_probe():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    form = {
        "action": "http://example.com/upload",
        "method": "POST",
        "enctype": "multipart/form-data",
        "fields": ["pickle_file"],
        "file_fields": ["pickle_file"],
        "source_url": "http://example.com/",
    }
    steps = planner.self_correct(
        step={"tool": "http_request", "target": "http://example.com/", "params": {}},
        result={"exit_code": 0},
        observations=[{"type": "form", "value": json.dumps(form)}],
        profile="exploit", scan_mode="quick", instruction="authorized wargame", force=True,
    )
    assert any(
        step["tool"] == "form_submit"
        and step["params"].get("files") == {"pickle_file": "SAGE_INVALID_SERIALIZED_OBJECT"}
        for step in steps
    )


def test_http_request_self_correct_skips_static_assets_and_limits_followups():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/static/app.js"},
        {"type": "endpoint", "value": "http://example.com/assets/logo.png"},
        {"type": "endpoint", "value": "http://example.com/login"},
        {"type": "endpoint", "value": "http://example.com/admin"},
        {"type": "endpoint", "value": "http://example.com/search"},
        {"type": "endpoint", "value": "http://example.com/graphql"},
        {"type": "auth_surface", "value": "http://example.com/login"},
        {"type": "api_finding", "value": "graphql_endpoint"},
    ]

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="graphql auth",
        force=True,
    )

    http_urls = [
        item["params"].get("url")
        for item in next_steps
        if item["tool"] == "http_request" and isinstance(item.get("params"), dict)
    ]
    assert "http://example.com/assets/logo.png" not in http_urls
    assert "http://example.com/login" in http_urls
    assert "http://example.com/graphql" in http_urls


def test_http_request_self_correct_does_not_starve_js_bundles_behind_asset_path_noise():
    # Regression: a live --passive-only crawl of an Angular SPA root (Juice Shop) discovered
    # main.js/polyfills.js/chunk-*.js as <script src> endpoints but the crawl never actually
    # fetched any of them - only a favicon under /assets/public/ - because (a) the old
    # limit=1 only ever queued a single same-priority followup per page, and (b) ".js" and
    # generic "/assets/"//static/" paths shared the same score, so alphabetical tie-break
    # arbitrarily picked the favicon over the app's own bundle. main.js is the single highest-
    # value passive discovery point for an SPA (core/js_routes.py extracts its whole API
    # surface), so starving it out defeated the point of following script tags at all.
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [
        {"type": "endpoint", "value": "http://example.com/assets/public/favicon_js.ico"},
        {"type": "endpoint", "value": "http://example.com/chunk-aaaa.js"},
        {"type": "endpoint", "value": "http://example.com/chunk-bbbb.js"},
        {"type": "endpoint", "value": "http://example.com/chunk-cccc.js"},
        {"type": "endpoint", "value": "http://example.com/main.js"},
    ]

    next_steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced",
        instruction="find issues", force=True,
    )

    http_urls = [
        item["params"].get("url")
        for item in next_steps
        if item["tool"] == "http_request" and isinstance(item.get("params"), dict)
    ]
    assert "http://example.com/main.js" in http_urls
    assert len([u for u in http_urls if str(u).endswith(".js")]) > 1


def test_http_request_self_correct_schedules_browser_only_when_needed():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}

    without_dynamic_hints = planner.self_correct(
        step=step,
        result=result,
        observations=[{"type": "endpoint", "value": "http://example.com/docs"}],
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="",
    )
    with_auth_form = planner.self_correct(
        step=step,
        result=result,
        observations=[
            {"type": "endpoint", "value": "http://example.com/login"},
            {
                "type": "form",
                "value": "{\"action\": \"http://example.com/login\", \"method\": \"POST\", \"fields\": [\"username\", \"password\"], \"source_url\": \"http://example.com/login\"}",
            },
        ],
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="",
    )

    assert all(item["tool"] != "browser_visit" for item in without_dynamic_hints)
    assert any(item["tool"] == "browser_visit" for item in with_auth_form)


def test_http_request_self_correct_dedupes_query_variants_for_get_followups():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login?next=/a"},
        {"type": "endpoint", "value": "http://example.com/login?next=/b"},
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    http_urls = [
        item["params"].get("url")
        for item in next_steps
        if item["tool"] == "http_request" and isinstance(item.get("params"), dict)
    ]
    assert len(http_urls) == 1


def test_http_request_browser_followup_uses_current_page_url():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com/login?next=/graphql", "params": {"method": "GET", "url": "http://example.com/login?next=/graphql"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login?next=/graphql"},
        {
            "type": "form",
            "value": "{\"action\": \"http://example.com/login?next=/graphql\", \"method\": \"POST\", \"fields\": [\"username\", \"password\"], \"source_url\": \"http://example.com/login?next=/graphql\"}",
        },
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    browser_steps = [item for item in next_steps if item["tool"] == "browser_visit"]
    assert browser_steps
    assert browser_steps[0]["params"].get("url") == "http://example.com/login?next=/graphql"


def test_self_correction_accepts_python_repr_form_observation():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "browser_visit", "target": "http://example.com/login", "params": {"url": "http://example.com/login"}}
    result = {"exit_code": 0}
    observations = [
        {
            "type": "form",
            "value": "{'action': 'http://example.com/login', 'method': 'POST', 'fields': ['username', 'password'], 'source_url': 'http://example.com/login'}",
        },
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    assert any(item["tool"] == "form_submit" for item in next_steps)


def test_self_correction_generates_wargame_form_payloads():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com/search", "params": {"url": "http://example.com/search"}}
    result = {"exit_code": 0}
    observations = [
        {
            "type": "form",
            "value": "{\"action\": \"http://example.com/search\", \"method\": \"GET\", \"fields\": [\"q\", \"id\"], \"source_url\": \"http://example.com/search\"}",
        },
    ]

    next_steps = planner.self_correct(
        step,
        result,
        observations=observations,
        profile="exploit",
        scan_mode="balanced",
        instruction="dreamhack flag sqli xss",
    )

    submitted = [
        item["params"].get("fields", {})
        for item in next_steps
        if item["tool"] == "form_submit"
    ]
    assert any(payload.get("q") == "SAGE_REFLECT_7x7" for payload in submitted)
    assert any("' OR '1'='1" in payload.values() for payload in submitted)
    assert any("<svg/onload=alert(1)>" in payload.values() for payload in submitted)


def test_self_correction_generates_default_wargame_credentials():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com/login.php", "params": {"url": "http://example.com/login.php"}}
    result = {"exit_code": 0}
    observations = [
        {
            "type": "form",
            "value": "{\"action\": \"http://example.com/login.php\", \"method\": \"POST\", \"fields\": [\"username\", \"password\"], \"source_url\": \"http://example.com/login.php\"}",
        },
    ]

    next_steps = planner.self_correct(
        step,
        result,
        observations=observations,
        profile="exploit",
        scan_mode="balanced",
        instruction="dreamhack flag",
    )

    submitted = [
        item["params"].get("fields", {})
        for item in next_steps
        if item["tool"] == "form_submit"
    ]
    assert {"username": "guest", "password": "guest"} in submitted


def test_self_correction_probes_flag_after_login_success():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "form_submit", "target": "http://example.com/login.php", "params": {}}
    result = {"exit_code": 0}
    observations = [
        {"type": "auth_signal", "value": "login_success:guest"},
        {"type": "capability", "value": "valid_credentials_found"},
    ]

    next_steps = planner.self_correct(
        step,
        result,
        observations=observations,
        profile="exploit",
        scan_mode="balanced",
        instruction="dreamhack flag",
    )

    paths = [
        item.get("params", {}).get("path")
        for item in next_steps
        if item.get("tool") == "http_request"
    ]
    targets = [
        item.get("target")
        for item in next_steps
        if item.get("tool") == "http_request" and item.get("params", {}).get("path") == "/flag.php"
    ]
    assert "/flag.php" in paths
    assert targets == ["http://example.com/"]


def test_self_correction_mutates_discovered_query_parameters():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"url": "http://example.com"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/item?id=1"},
    ]

    next_steps = planner.self_correct(
        step,
        result,
        observations=observations,
        profile="exploit",
        scan_mode="balanced",
        instruction="dreamhack sqli",
    )

    requests = [
        item["params"].get("params", {})
        for item in next_steps
        if item["tool"] == "http_request"
    ]
    assert any(payload.get("id") == "' OR '1'='1" for payload in requests)


def test_self_correction_generates_deterministic_endpoint_validation_requests():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"url": "http://example.com"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/api/users/1"},
        {"type": "endpoint", "value": "http://example.com/search?q=test"},
        {"type": "candidate_signal", "value": "IDOR:http://example.com/api/users/1"},
    ]

    next_steps = planner.self_correct(
        step,
        result,
        observations=observations,
        profile="normal",
        scan_mode="deep",
        instruction="offline recon",
    )

    requests = [item.get("params", {}) for item in next_steps if item.get("tool") == "http_request"]
    assert any(req.get("url") == "http://example.com/api/users/1" and req.get("params", {}).get("id") == "1" for req in requests)
    assert any(req.get("url") == "http://example.com/search?q=test" and req.get("params", {}).get("q") == "SAGE_REFLECT_7x7" for req in requests)


def test_self_correction_uses_source_webdav_credential_hints_for_wargame():
    class _KG:
        def summary(self):
            return {
                "top_findings": [
                    {"type": "source_hint", "value": "webdav_enabled:/user/", "confidence": 0.92},
                    {
                        "type": "credential",
                        "value": "sha256:admin:285a378cf7a63c69502be1885ef9c23abe27e07e141effb6e56545b1dd66dce8@src/user/admin.json",
                        "confidence": 0.9,
                    },
                ]
            }

    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"url": "http://example.com"}}
    result = {"exit_code": 0}

    next_steps = planner.self_correct(
        step,
        result,
        observations=[],
        profile="safe",
        scan_mode="balanced",
        instruction="dreamhack wargame flag",
        kg=_KG(),
    )

    sequence_steps = [
        item for item in next_steps
        if item.get("tool") == "http_request" and item.get("params", {}).get("sequence")
    ]
    assert sequence_steps
    sequence = sequence_steps[0]["params"]["sequence"]
    assert sequence[0]["method"] == "PUT"
    assert sequence[0]["url"] == "http://example.com/user/admin.json"
    assert "\"id\": \"admin\"" in sequence[0]["data"]
    assert sequence[1]["method"] == "POST"
    assert sequence[1]["data"]["username"] == "admin"
    assert sequence[2]["path"] == "/flag.php"


def test_self_correction_probes_document_api_with_admin_header_for_wargame():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com/share", "params": {"url": "http://example.com/share"}}
    result = {"exit_code": 0}
    observations = [{"type": "endpoint", "value": "http://example.com/api/docs"}]

    next_steps = planner.self_correct(
        step,
        result,
        observations=observations,
        profile="safe",
        scan_mode="balanced",
        instruction="dreamhack wargame flag",
    )

    admin_doc_api = [
        item for item in next_steps
        if item.get("tool") == "http_request"
        and item.get("params", {}).get("url") == "http://example.com/api/docs"
        and item.get("params", {}).get("headers", {}).get("X-User") == "admin"
    ]
    assert admin_doc_api


def test_self_correction_fetches_privileged_document_with_referer_for_wargame():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com/api/docs", "params": {"url": "http://example.com/api/docs"}}
    result = {"exit_code": 0}
    observations = [{"type": "exposure", "value": "privileged_document_id:255"}]

    next_steps = planner.self_correct(
        step,
        result,
        observations=observations,
        profile="safe",
        scan_mode="balanced",
        instruction="dreamhack wargame flag",
    )

    doc_steps = [
        item for item in next_steps
        if item.get("tool") == "http_request" and item.get("params", {}).get("path") == "/doc/255"
    ]
    assert doc_steps
    headers = doc_steps[0]["params"]["headers"]
    assert headers["X-User"] == "admin"
    assert headers["Referer"] == "http://example.com/share"


def test_self_correction_synthesizes_generic_prefix_oracle_solver_from_source(tmp_path):
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    repo = tmp_path / "repo"
    repo.mkdir()
    source = """
import random
import string
secret = ""
alphabet = string.ascii_lowercase + string.digits
for i in range(4):
    secret += str(random.choice(alphabet))
pin = random.randint(100, 200)
def index():
    code = request.form.get("box", "")
    answer = request.form.get("pin", "")
    if code != "" and secret[0:len(code)] == code:
        if code == secret and answer == str(pin):
            return "FLAG:" + FLAG
        return "Good"
    return "Wrong"
"""

    next_steps = planner.self_correct(
        step={"tool": "agent_shell", "target": str(repo), "params": {}},
        result={"exit_code": 0, "stdout": source},
        observations=[],
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="wargame flag target http://example.com/",
        force=True,
    )

    solver_steps = [
        item for item in next_steps
        if item.get("tool") == "agent_shell"
        and item.get("params", {}).get("sage_solver") == "prefix_oracle"
    ]
    assert solver_steps
    script = shlex.split(solver_steps[0]["params"]["command"])[2]
    assert "prefix_field = 'box'" in script
    assert "password_field = 'pin'" in script
    assert "target_length = 4" in script
    assert "password_min = 100" in script
    assert "password_max = 200" in script
    assert "locker_num" not in script


def test_self_correction_synthesizes_collation_reset_confusion_solver_from_source(tmp_path):
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    repo = tmp_path / "repo"
    repo.mkdir()
    source = """
from flask import request, session
from db import db_get_user_by_username, db_create_reset_token

users = {}
inbox = {}

def inbox_post(account, text):
    inbox.setdefault(account, []).append(text)

@app.route("/legacy/signup", methods=["POST"])
def legacy_signup():
    account = request.form.get("username", "").strip().lower()
    users[account] = "hash"

@app.route("/legacy/login", methods=["POST"])
def legacy_login():
    account = request.form.get("username", "").strip()
    if account in users:
        session["user"] = account

@app.route("/legacy/mypage")
def legacy_mypage():
    return str(inbox.get(session["user"], []))

@app.route("/modern/request-password-change", methods=["POST"])
def modern_reset_request():
    account = request.form.get("username", "").strip()
    if db_get_user_by_username(account):
        token = db_create_reset_token(username=db_get_user_by_username(account)["username"], ttl_minutes=30)
        inbox_post(account, "/modern/change-password/" + token)
    abort(501)

@app.route("/modern/change-password/<token>", methods=["POST"])
def modern_change(token):
    pass

@app.route("/modern/login", methods=["POST"])
def modern_login():
    pass

@app.route("/modern/mypage")
def modern_mypage():
    pass

inbox_post("rootuser", open("./flag.txt").readline())
"""

    next_steps = planner.self_correct(
        step={"tool": "agent_shell", "target": str(repo), "params": {}},
        result={"exit_code": 0, "stdout": source},
        observations=[],
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="dreamhack flag target http://example.com/",
        force=True,
    )

    solver_steps = [
        item for item in next_steps
        if item.get("tool") == "agent_shell"
        and item.get("params", {}).get("sage_solver") == "collation_reset_confusion"
    ]
    assert solver_steps
    script = shlex.split(solver_steps[0]["params"]["command"])[2]
    assert "privileged = 'rootuser'" in script
    assert "v1_signup = '/legacy/signup'" in script
    assert "v2_request_reset = '/modern/request-password-change'" in script
    assert "playingwithlogin" not in script
