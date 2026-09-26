"""Dashboard API tests.

The API can start scans and reads a directory tree named from client input, so the
cases that matter are the boundary ones: path traversal and scan-option validation.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

# TestClient needs both fastapi and httpx. Guard both, and import through the guard,
# so a machine without the dashboard extra skips these tests instead of failing the
# whole suite at collection time.
pytest.importorskip("fastapi", reason="dashboard extra not installed")
pytest.importorskip("httpx", reason="dev extra not installed")
TestClient = pytest.importorskip(
    "fastapi.testclient", reason="dashboard extra not installed"
).TestClient

from ui.server.app import create_app  # noqa: E402
from ui.server.artifacts import ArtifactNotFound, ArtifactStore  # noqa: E402
from ui.server.scans import ScanOptions, ScanRequestError, safe_target_dir  # noqa: E402


@pytest.fixture()
def project(tmp_path: Path) -> Path:
    run_dir = tmp_path / "artifacts" / "http_example.com_a?b=1" / "run-001"
    (run_dir / "findings" / "cand-0001" / "evidence").mkdir(parents=True)
    (run_dir / "candidates.json").write_text(
        json.dumps({"count": 1, "candidates": [{"candidate_id": "cand-0001", "vuln_class": "SSRF", "score": 0.9}]}),
        encoding="utf-8",
    )
    (run_dir / "verification.json").write_text(
        json.dumps({"verdict": "pass", "final_score": 81, "finding_verdict": "confirmed"}), encoding="utf-8"
    )
    (run_dir / "metrics.json").write_text(json.dumps({"http_requests": 12, "total_run_ms": 2500.0}), encoding="utf-8")
    (run_dir / "report.md").write_text("# report\n", encoding="utf-8")
    (run_dir / "findings" / "cand-0001" / "candidate.json").write_text(
        json.dumps({"candidate_id": "cand-0001", "vuln_class": "SSRF"}), encoding="utf-8"
    )
    (run_dir / "findings" / "cand-0001" / "evidence" / "01_evi.json").write_text(
        json.dumps({"evidence_id": "evi-1", "tool": "http_request"}), encoding="utf-8"
    )
    # A file outside the run store; no endpoint may ever reach it.
    (tmp_path / "secret.txt").write_text("do-not-serve", encoding="utf-8")
    return tmp_path


@pytest.fixture()
def client(project: Path) -> TestClient:
    return TestClient(create_app(project))


TARGET = "http_example.com_a?b=1"


def test_lists_targets_and_runs(client: TestClient) -> None:
    targets = client.get("/api/targets").json()
    assert targets["total"] == 1
    assert targets["items"][0]["target"] == TARGET
    assert targets["items"][0]["latest_run"] == "run-001"

    runs = client.get("/api/runs", params={"target": TARGET}).json()
    assert [item["run"] for item in runs["items"]] == ["run-001"]
    assert runs["items"][0]["verdict"] == "pass"
    assert runs["items"][0]["top_vuln_classes"] == ["SSRF"]


def test_run_detail_includes_documents_and_findings(client: TestClient) -> None:
    detail = client.get("/api/run", params={"target": TARGET, "run": "run-001"}).json()
    assert detail["summary"]["final_score"] == 81
    assert detail["documents"]["metrics"]["http_requests"] == 12
    assert len(detail["findings"]) == 1
    assert detail["findings"][0]["evidence_files"] == ["01_evi.json"]


def test_missing_document_is_null_not_an_error(client: TestClient) -> None:
    detail = client.get("/api/run", params={"target": TARGET, "run": "run-001"}).json()
    assert detail["documents"]["llm_usage"] is None


def test_evidence_is_served_by_exact_name(client: TestClient) -> None:
    response = client.get(
        "/api/run/evidence",
        params={"target": TARGET, "run": "run-001", "finding_id": "cand-0001", "filename": "01_evi.json"},
    )
    assert response.status_code == 200
    assert response.json()["evidence_id"] == "evi-1"


@pytest.mark.parametrize(
    "target",
    ["../..", "..", "a/../b", "/etc/passwd", "", "http_example.com_a?b=1/../.."],
)
def test_target_traversal_is_rejected(client: TestClient, target: str) -> None:
    assert client.get("/api/runs", params={"target": target}).status_code == 404


def test_evidence_traversal_is_rejected(client: TestClient) -> None:
    response = client.get(
        "/api/run/evidence",
        params={
            "target": TARGET,
            "run": "run-001",
            "finding_id": "cand-0001",
            "filename": "../../../../secret.txt",
        },
    )
    assert response.status_code == 404


def test_unknown_document_name_is_rejected(client: TestClient, project: Path) -> None:
    store = ArtifactStore(project)
    with pytest.raises(ArtifactNotFound):
        store.document(TARGET, "run-001", "../../secret")


def test_scan_requires_a_scope() -> None:
    # An empty allowlist makes ScopeGuard permit every host, so the API must refuse it.
    with pytest.raises(ScanRequestError, match="scope rule is required"):
        ScanOptions.parse({"target": "http://127.0.0.1:9/"})


@pytest.mark.parametrize(
    "payload",
    [
        {"target": "http://127.0.0.1:9/", "scope": ["a; rm -rf /"]},
        {"target": "http://127.0.0.1:9/", "scope": ["$(id)"]},
        {"target": "http://127.0.0.1:9/", "scope": ["--output=/tmp/x"]},
    ],
)
def test_scope_rules_reject_shell_and_flag_syntax(payload: dict) -> None:
    with pytest.raises(ScanRequestError, match="invalid scope rule"):
        ScanOptions.parse(payload)


@pytest.mark.parametrize("target", ["file:///etc/passwd", "ftp://example.com", "", "   "])
def test_target_scheme_is_restricted(target: str) -> None:
    with pytest.raises(ScanRequestError):
        ScanOptions.parse({"target": target, "scope": ["example.com"]})


def test_invalid_enum_values_are_rejected() -> None:
    with pytest.raises(ScanRequestError, match="profile"):
        ScanOptions.parse({"target": "http://a.test/", "scope": ["a.test"], "profile": "root"})
    with pytest.raises(ScanRequestError, match="scan_mode"):
        ScanOptions.parse({"target": "http://a.test/", "scope": ["a.test"], "scan_mode": "nuke"})


@pytest.mark.parametrize(
    ("field", "value"),
    [("max_rps", 99999), ("max_requests", 0), ("max_candidates", -1), ("max_wall_time", 0.0)],
)
def test_numeric_limits_are_bounded(field: str, value: float) -> None:
    with pytest.raises(ScanRequestError, match=field):
        ScanOptions.parse({"target": "http://a.test/", "scope": ["a.test"], field: value})


def test_argv_is_a_list_with_no_shell_metacharacters() -> None:
    options = ScanOptions.parse(
        {
            "target": "http://a.test/x?y=1",
            "scope": ["a.test", "*.a.test"],
            "profile": "normal",
            "instruction": "find flag; echo pwned",
            "offline": True,
        }
    )
    argv = options.argv()
    assert argv[3] == "run"
    assert argv[4] == "http://a.test/x?y=1"
    assert argv.count("--scope") == 2
    # The instruction travels as a single argv element, so its ';' is data, not syntax.
    assert "find flag; echo pwned" in argv
    assert all(isinstance(part, str) for part in argv)


def test_dashboard_exposes_scoped_advanced_scan_options() -> None:
    options = ScanOptions.parse({
        "target": "http://a.test/",
        "scope": ["a.test"],
        "program_rules": "Rate limit: 2 requests per second",
        "llm_budget_usd": 2.0,
        "auto_auth": True,
        "auto_idor": True,
        "wargame": True,
        "poc": True,
        "burp": True,
    })
    argv = options.argv()
    assert argv[argv.index("--program-rules") + 1] == "Rate limit: 2 requests per second"
    assert argv[argv.index("--llm-budget-usd") + 1] == "2.0"
    assert {"--auto-auth", "--auto-idor", "--wargame", "--poc", "--burp", "--approve-burp"} <= set(argv)


def test_passive_scan_rejects_conflicting_actions() -> None:
    base = {"target": "http://a.test/", "scope": ["a.test"], "passive_only": True}
    assert ScanOptions.parse(base).offline is True
    assert ScanOptions.parse({**base, "triage_with_llm": True}).offline is False
    with pytest.raises(ScanRequestError, match="passive_only"):
        ScanOptions.parse({**base, "poc": True})
    with pytest.raises(ScanRequestError, match="cannot run offline"):
        ScanOptions.parse({**base, "triage_with_llm": True, "offline": True})
    with pytest.raises(ScanRequestError, match="must be a boolean"):
        ScanOptions.parse({**base, "burp": "false"})


def test_dashboard_browser_login_requires_automatic_completion() -> None:
    base = {"target": "https://app.example.com/", "scope": ["app.example.com"], "interactive_login": True}
    with pytest.raises(ScanRequestError, match="login_complete_url"):
        ScanOptions.parse(base)
    options = ScanOptions.parse({
        **base,
        "login_url": "https://login.example.com/",
        "login_complete_url": "**/dashboard*",
        "login_browser": "chrome",
        "auth_scope": ["login.example.com"],
    })
    argv = options.argv()
    assert {"--interactive-login", "--login-complete-url", "--auth-scope"} <= set(argv)
    assert argv[argv.index("--login-complete-url") + 1] == "**/dashboard*"


def test_artifact_target_naming_matches_orchestrator() -> None:
    from sage.core.orchestrator import SAGECoreOrchestrator

    target = "http://127.0.0.1:8911/?name=x"
    assert safe_target_dir(target) == SAGECoreOrchestrator._safe_target(target)


def test_api_rejects_bad_scan_payload(client: TestClient) -> None:
    response = client.post("/api/scans", json={"target": "http://127.0.0.1:9/"})
    assert response.status_code == 400
    assert "scope" in response.json()["detail"]


def test_spa_shell_is_never_cached(tmp_path: Path) -> None:
    """A cached index.html keeps pointing at the previous build's hashed assets,
    so the dashboard would silently serve stale code after every rebuild."""
    dist = tmp_path / "ui" / "web" / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<html><body>shell</body></html>", encoding="utf-8")
    (dist / "assets" / "index-abc123.js").write_text("console.log(1)", encoding="utf-8")

    import ui.server.app as app_module

    original = app_module.WEB_DIST
    app_module.WEB_DIST = dist
    try:
        client = TestClient(app_module.create_app(tmp_path))
        shell = client.get("/")
        assert shell.status_code == 200
        assert "no-store" in shell.headers.get("cache-control", "")

        deep_link = client.get("/targets/anything/run-001")
        assert deep_link.status_code == 200
        assert "no-store" in deep_link.headers.get("cache-control", "")

        # Hashed asset names change on every rebuild, so those may cache forever.
        asset = client.get("/assets/index-abc123.js")
        assert asset.status_code == 200
        assert "immutable" in asset.headers.get("cache-control", "")
    finally:
        app_module.WEB_DIST = original


# -- Korean report rendering -------------------------------------------------

from ui.server.report_ko import localize  # noqa: E402


def test_report_headings_and_labels_are_translated() -> None:
    source = "\n".join([
        "# SAGE Security Assessment",
        "",
        "- Target: `http://a.test/x?q=1`",
        "- Overall risk: **High**",
        "- Root-cause findings: `1 confirmed`, `0 likely`, `2 suspected`",
        "",
        "## Executive Summary",
        "",
        "| Class | Severity | Status | Confidence |",
        "| --- | --- | --- | ---: |",
        "| SQLi | high | confirmed | 0.92 |",
    ])
    out = localize(source)
    assert "# SAGE 보안 점검 결과" in out
    assert "- 대상: `http://a.test/x?q=1`" in out
    assert "- 종합 위험도: **높음**" in out
    assert "- 근본원인 발견: `1 증명됨`, `0 유력`, `2 미검증`" in out
    assert "## 요약 판단" in out
    assert "| 분류 | 심각도 | 상태 | 신뢰도 |" in out
    assert "| SQLi | high | 증명됨 | 0.92 |" in out


def test_machine_lines_and_code_fences_are_left_alone() -> None:
    """Evidence records and code blocks must survive translation byte for byte."""
    machine = "- `evi-1` tool=http_request runner=builtin exit_code=0 observations=11"
    fenced = "```\n- Target: not a label, inside a fence\nStatus: confirmed\n```"
    source = f"## Summary\n{machine}\n{fenced}\n"
    out = localize(source)
    assert "## 실행 요약" in out
    assert machine in out
    assert "- Target: not a label, inside a fence" in out
    assert "Status: confirmed" in out


def test_unknown_sentences_stay_in_english() -> None:
    """An untranslated sentence is passed through rather than mangled."""
    source = "A brand new sentence the generator just started emitting.\n"
    assert localize(source).strip() == source.strip()


def test_evidence_ids_and_urls_are_never_rewritten() -> None:
    source = "- Evidence: `evi-20260907125329-e16a90`\n- Affected surface: `http://127.0.0.1:3000/x?q=confirmed`\n"
    out = localize(source)
    assert "evi-20260907125329-e16a90" in out
    assert "http://127.0.0.1:3000/x?q=confirmed" in out
    assert "- 증거:" in out and "- 영향 받는 표면:" in out


def test_dynamic_counts_keep_their_numbers() -> None:
    source = (
        "SAGE confirmed 3 finding(s) using execution-linked evidence. "
        "The sections below separate proven behavior from unverified candidates and reviewer judgment."
    )
    out = localize(source)
    assert "3건을 확정했습니다" in out
    assert "SAGE" in out


def test_api_serves_korean_by_default_and_english_on_request(client: TestClient) -> None:
    korean = client.get("/api/run/text", params={"target": TARGET, "run": "run-001", "name": "report_md"})
    english = client.get(
        "/api/run/text", params={"target": TARGET, "run": "run-001", "name": "report_md", "lang": "en"}
    )
    assert korean.status_code == 200 and english.status_code == 200
    assert english.text == "# report\n"

    bad = client.get(
        "/api/run/text", params={"target": TARGET, "run": "run-001", "name": "report_md", "lang": "fr"}
    )
    assert bad.status_code == 422


def test_verification_prose_is_localized_without_touching_machine_fields() -> None:
    from ui.server.report_ko import localize_verification

    document = {
        "verdict": "pass",
        "confirmation_summary": {"confirmed": 1},
        "confirmations": [
            {
                "vuln_class": "SQLi",
                "status": "confirmed",
                "severity": "high",
                "confidence": 0.92,
                "rationale": "Crafted input introduced a database error absent from the baseline response.",
                "impact_basis": "Severity retained from the class-specific deterministic rule.",
                "evidence_ids": ["evi-20260907125329-e16a90"],
                "surface": "http://127.0.0.1:3000/x?q=confirmed",
                "llm_overridable": False,
            }
        ],
    }
    out = localize_verification(document)
    record = out["confirmations"][0]

    assert "데이터베이스 오류" in record["rationale"]
    # Machine values must survive byte for byte.
    assert record["status"] == "confirmed"
    assert record["severity"] == "high"
    assert record["confidence"] == 0.92
    assert record["evidence_ids"] == ["evi-20260907125329-e16a90"]
    assert record["surface"] == "http://127.0.0.1:3000/x?q=confirmed"
    assert record["llm_overridable"] is False
    assert out["verdict"] == "pass"
    # The original document is not mutated.
    assert document["confirmations"][0]["rationale"].startswith("Crafted input")


def test_unknown_rationale_passes_through() -> None:
    from ui.server.report_ko import localize_sentence

    novel = "A rule the engine only just started emitting."
    assert localize_sentence(novel) == novel


def test_verification_localization_tolerates_odd_shapes() -> None:
    from ui.server.report_ko import localize_verification

    assert localize_verification(None) is None
    assert localize_verification({"confirmations": "not-a-list"}) == {"confirmations": "not-a-list"}
    assert localize_verification({"confirmations": [None, 3]})["confirmations"] == [None, 3]


def test_run_detail_lang_parameter(client: TestClient) -> None:
    ok = client.get("/api/run", params={"target": TARGET, "run": "run-001", "lang": "en"})
    assert ok.status_code == 200
    bad = client.get("/api/run", params={"target": TARGET, "run": "run-001", "lang": "de"})
    assert bad.status_code == 422
