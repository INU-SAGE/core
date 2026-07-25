from __future__ import annotations

import requests
import pytest

from sage.evalkit.harness import TargetSpec
from sage.evalkit.labs.edge_https_suite import start_edge_https_suite
from sage.evalkit.scoring import score_run


@pytest.mark.filterwarnings("ignore:Unverified HTTPS request")
def test_edge_https_lab_exercises_retry_waf_and_out_of_scope_redirect():
    specs, stop = start_edge_https_suite()
    target = specs[0].target
    try:
        first = requests.get(target, verify=False, timeout=2)
        second = requests.get(target, verify=False, timeout=2)
        waf_url = target.replace("id=1", "id=1%20OR%201=1")
        requests.get(waf_url, verify=False, timeout=2)
        waf = requests.get(waf_url, verify=False, timeout=2)
        redirect_url = target.split("/edge/", 1)[0] + "/edge/redirect"
        requests.get(redirect_url, verify=False, timeout=2, allow_redirects=False)
        redirect = requests.get(redirect_url, verify=False, timeout=2, allow_redirects=False)

        assert first.status_code == 429
        assert first.headers["Retry-After"] == "0.01"
        assert second.status_code == 200
        assert second.headers["Via"] == "1.1 sage-edge"
        assert waf.status_code == 403
        assert redirect.status_code == 302
        assert redirect.headers["Location"].startswith("https://out-of-scope.invalid/")
    finally:
        stop()


def test_edge_https_benchmark_requires_tls_and_strict_egress(tmp_path, monkeypatch):
    import sage.evalkit.labs.edge_https_suite as edge_suite
    import sage.evalkit.run_eval as run_eval

    spec = TargetSpec(
        name="edge",
        target="https://127.0.0.1/edge/item?id=1",
        expected_classes=["SQLi"],
    )
    monkeypatch.setattr(edge_suite, "start_edge_https_suite", lambda: ([spec], lambda: None))

    def scored(current, **kwargs):
        return score_run(
            target=current.name,
            expected_classes=current.expected_classes,
            confirmations=[{"vuln_class": "SQLi", "status": "confirmed"}],
            metrics={
                "wall_time_sec": 0.1,
                "network_tls_intercepted_tunnels": 1,
                "network_tls_interception_failures": 0,
                "network_strict_egress_steps": 1,
            },
        )

    monkeypatch.setattr(run_eval, "run_scored", scored)
    result = run_eval.run_edge_https_benchmark(cache_dir=str(tmp_path))

    assert result["passed"] is True
    assert all(result["controls"].values())


def test_edge_https_benchmark_fails_without_strict_egress(tmp_path, monkeypatch):
    import sage.evalkit.labs.edge_https_suite as edge_suite
    import sage.evalkit.run_eval as run_eval

    spec = TargetSpec(
        name="edge",
        target="https://127.0.0.1/edge/item?id=1",
        expected_classes=["SQLi"],
    )
    monkeypatch.setattr(edge_suite, "start_edge_https_suite", lambda: ([spec], lambda: None))
    monkeypatch.setattr(
        run_eval,
        "run_scored",
        lambda current, **kwargs: score_run(
            target=current.name,
            expected_classes=current.expected_classes,
            confirmations=[{"vuln_class": "SQLi", "status": "confirmed"}],
            metrics={
                "wall_time_sec": 0.1,
                "network_tls_intercepted_tunnels": 1,
                "network_tls_interception_failures": 0,
                "network_strict_egress_steps": 0,
            },
        ),
    )

    result = run_eval.run_edge_https_benchmark(cache_dir=str(tmp_path))

    assert result["passed"] is False
    assert result["controls"]["strict_egress"] is False
