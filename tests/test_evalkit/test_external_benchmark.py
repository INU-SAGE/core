from __future__ import annotations

from sage.evalkit.harness import TargetSpec, _csrf_value, _prepare_benchmark_session, load_targets
from sage.evalkit.run_eval import run_external_benchmarks


def test_csrf_value_supports_attribute_order():
    assert _csrf_value('<input name="token" value="abc">', "token") == "abc"
    assert _csrf_value('<input value="xyz" type="hidden" name="token">', "token") == "xyz"


def test_load_targets_skips_explicitly_disabled_cases(tmp_path):
    manifest = tmp_path / "targets.yaml"
    manifest.write_text(
        "targets:\n"
        "  - {name: enabled, target: 'http://one/'}\n"
        "  - {name: disabled, target: 'http://two/', enabled: false}\n",
        encoding="utf-8",
    )
    assert [item.name for item in load_targets(manifest)] == ["enabled"]


def test_prepare_benchmark_session_keeps_login_in_runner_session():
    class _Response:
        text = '<input name="csrf" value="token-1">logged in'

        def raise_for_status(self):
            return None

    class _Session:
        def __init__(self):
            self.headers = {}
            self.cookies = _Cookies()
            self.calls = []

        def get(self, url, **kwargs):
            self.calls.append(("GET", url, kwargs))
            return _Response()

        def request(self, method, url, **kwargs):
            self.calls.append((method, url, kwargs))
            return _Response()

    class _Cookies(dict):
        def update(self, values):
            super().update(values)

    session = _Session()
    http = type("HTTP", (), {"_session": lambda self, target: session})()
    browser = type("Browser", (), {"session_cookies": []})()
    orch = type("Orch", (), {"runtime": type("Runtime", (), {"http": http, "browser": browser})()})()
    spec = TargetSpec(
        name="external",
        target="http://127.0.0.1/app",
        session_setup={
            "cookies": {"security": "low"},
            "login": {
                "url": "http://127.0.0.1/login",
                "csrf_field": "csrf",
                "fields": {"username": "admin", "password": "password"},
            },
        },
    )
    _prepare_benchmark_session(orch, spec)
    assert session.cookies["security"] == "low"
    assert session.calls[1][2]["data"]["csrf"] == "token-1"
    assert {cookie["name"] for cookie in browser.session_cookies} == {"security"}


def test_external_benchmark_separates_groups_and_skips_unavailable(tmp_path, monkeypatch):
    import sage.evalkit.run_eval as run_eval
    from sage.evalkit.scoring import score_run

    manifest = tmp_path / "targets.yaml"
    manifest.write_text(
        "targets:\n"
        "  - {name: one, target: 'http://one/', expected: [SQLi], benchmark_group: juice}\n"
        "  - {name: two, target: 'http://two/', expected: [XSS], benchmark_group: dvwa}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(run_eval, "target_available", lambda spec: (spec.name == "one", "test"))
    monkeypatch.setattr(
        run_eval,
        "run_scored",
        lambda spec, **kwargs: score_run(
            target=spec.name,
            expected_classes=spec.expected_classes,
            confirmations=[{"vuln_class": "SQLi", "status": "confirmed"}],
            metrics={"benchmark_group": spec.benchmark_group, "wall_time_sec": 0.1},
        ),
    )
    result = run_external_benchmarks(str(manifest), cache_dir=str(tmp_path / "cache"))
    assert result["available"] == 1
    assert len(result["skipped"]) == 1
    assert set(result["groups"]) == {"juice"}
    assert result["passed"] is True


def test_external_benchmark_enforces_confirmed_recall_floor(tmp_path, monkeypatch):
    import sage.evalkit.run_eval as run_eval
    from sage.evalkit.scoring import score_run

    manifest = tmp_path / "targets.yaml"
    manifest.write_text(
        "targets:\n"
        "  - {name: one, target: 'http://one/', expected: [SQLi], benchmark_group: juice}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(run_eval, "target_available", lambda spec: (True, "ok"))
    monkeypatch.setattr(
        run_eval,
        "run_scored",
        lambda spec, **kwargs: score_run(
            target=spec.name,
            expected_classes=spec.expected_classes,
            metrics={"benchmark_group": spec.benchmark_group, "wall_time_sec": 0.1},
        ),
    )

    result = run_external_benchmarks(
        str(manifest),
        cache_dir=str(tmp_path / "cache"),
        min_confirmed_recall=0.5,
    )

    assert result["overall"]["confirmed_recall"] == 0.0
    assert result["passed"] is False


def test_external_benchmark_fails_on_confirmed_false_positive(tmp_path, monkeypatch):
    import sage.evalkit.run_eval as run_eval
    from sage.evalkit.scoring import score_run

    manifest = tmp_path / "targets.yaml"
    manifest.write_text(
        "targets:\n"
        "  - {name: one, target: 'http://one/', expected: [SQLi], benchmark_group: juice}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(run_eval, "target_available", lambda spec: (True, "ok"))
    monkeypatch.setattr(
        run_eval,
        "run_scored",
        lambda spec, **kwargs: score_run(
            target=spec.name,
            expected_classes=spec.expected_classes,
            confirmations=[
                {"vuln_class": "SQLi", "status": "confirmed"},
                {"vuln_class": "XSS", "status": "confirmed"},
            ],
            metrics={"benchmark_group": spec.benchmark_group, "wall_time_sec": 0.1},
        ),
    )

    result = run_external_benchmarks(str(manifest), cache_dir=str(tmp_path / "cache"))

    assert result["overall"]["false_positives"] == 1
    assert result["passed"] is False
