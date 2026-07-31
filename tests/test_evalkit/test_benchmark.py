from __future__ import annotations

import json
import os

from sage.evalkit.harness import _run_metrics
from sage.evalkit.run_eval import _cache_settings, _eval_llm_mode, _run_all
from sage.evalkit.scoring import score_run


def test_run_metrics_reads_tool_and_cache_counts(tmp_path):
    runlog = tmp_path / "runlog.json"
    runlog.write_text(
        json.dumps(
            [
                {"tool": "http_request", "runner": "builtin", "cached": True},
                {"tool": "dom_xss_probe", "runner": "builtin_browser", "cached": False},
                {"tool": "http_request", "runner": "builtin", "cached": False},
            ]
        ),
        encoding="utf-8",
    )
    metrics = _run_metrics(
        {"runlog_path": str(runlog), "metrics": {"request_count": 9}},
        wall_time_sec=2.3456789,
    )
    assert metrics["wall_time_sec"] == 2.345679
    assert metrics["tool_runs"] == 3
    assert metrics["cache_hits"] == 1
    assert metrics["http_request_steps"] == 2
    assert metrics["request_count"] == 9
    assert metrics["active_probe_steps"] == 1
    assert metrics["failed_steps"] == 0
    assert metrics["surface_funnel"] == {
        "discovered_endpoints": 0,
        "discovered_parameters": 0,
        "injection_points": 0,
    }
    assert metrics["tool_counts"] == {"dom_xss_probe": 1, "http_request": 2}


def test_run_metrics_maps_exact_orchestrator_http_count(tmp_path):
    runlog = tmp_path / "runlog.json"
    runlog.write_text("[]", encoding="utf-8")

    metrics = _run_metrics(
        {"runlog_path": str(runlog), "metrics": {"http_requests": 17}},
        wall_time_sec=0.5,
    )

    assert metrics["request_count"] == 17


def test_run_metrics_tracks_discovery_before_active_probe_mutations(tmp_path):
    runlog = tmp_path / "runlog.json"
    runlog.write_text(
        json.dumps(
            [
                {"tool": "http_request", "runner": "builtin", "exit_code": 0},
                {"tool": "ssti_probe", "runner": "builtin", "exit_code": 0},
            ]
        ),
        encoding="utf-8",
    )
    evidence = [
        {
            "step": {"tool": "http_request"},
            "observations": [
                {"type": "endpoint", "value": "http://t/process?v=x"},
                {"type": "parameter", "value": "v"},
            ],
        },
        {
            "step": {"tool": "ssti_probe"},
            "observations": [
                {"type": "endpoint", "value": "http://t/process?v=%7B%7B7*7%7D%7D"},
                {"type": "parameter", "value": "v"},
            ],
        },
        {
            "step": {
                "tool": "http_request",
                "params": {"params": {"id": "' OR '1'='1"}},
            },
            "observations": [
                {"type": "endpoint", "value": "http://t/process?v=x&id=%27"},
                {"type": "parameter", "value": "id"},
            ],
        },
    ]

    metrics = _run_metrics(
        {"runlog_path": str(runlog)},
        wall_time_sec=0.2,
        evidence_items=evidence,
    )

    assert metrics["active_probe_steps"] == 1
    assert metrics["surface_funnel"] == {
        "discovered_endpoints": 1,
        "discovered_parameters": 1,
        "injection_points": 1,
    }


def test_cache_settings_isolate_cold_and_reuse_warm(tmp_path):
    cold_one = _cache_settings(
        cache_mode="cold", cache_root=tmp_path, key="target", repetition=1
    )
    cold_two = _cache_settings(
        cache_mode="cold", cache_root=tmp_path, key="target", repetition=2
    )
    warm_one = _cache_settings(
        cache_mode="warm", cache_root=tmp_path, key="target", repetition=1
    )
    warm_two = _cache_settings(
        cache_mode="warm", cache_root=tmp_path, key="target", repetition=2
    )
    assert cold_one[0] is True and cold_two[0] is True
    assert cold_one[1] != cold_two[1]
    assert warm_one == warm_two
    assert _cache_settings(
        cache_mode="off", cache_root=tmp_path, key="target", repetition=1
    ) == (False, None)


def test_eval_disables_llm_by_default_and_restores_environment(monkeypatch):
    monkeypatch.setenv("SAGE_MAX_LLM_CALLS", "7")

    with _eval_llm_mode(False):
        assert os.environ["SAGE_MAX_LLM_CALLS"] == "0"

    assert os.environ["SAGE_MAX_LLM_CALLS"] == "7"
    with _eval_llm_mode(True):
        assert os.environ["SAGE_MAX_LLM_CALLS"] == "7"


def test_run_all_repeats_and_passes_isolated_cache_settings(tmp_path, monkeypatch):
    from sage.evalkit.harness import TargetSpec
    import sage.evalkit.run_eval as run_eval

    spec = TargetSpec(name="demo", target="http://127.0.0.1/", expected_classes=["XSS"])
    calls = []

    monkeypatch.setattr(run_eval, "load_targets", lambda path: [spec])

    def fake_run_scored(current, **kwargs):
        calls.append(kwargs)
        return score_run(
            target=current.name,
            expected_classes=current.expected_classes,
            metrics={"wall_time_sec": 0.01, "tool_runs": 1},
        )

    monkeypatch.setattr(run_eval, "run_scored", fake_run_scored)
    scores = _run_all(
        "targets.yaml",
        repeat=3,
        cache_mode="cold",
        cache_dir=str(tmp_path),
    )
    assert len(scores) == 3
    assert [score.metrics["repetition"] for score in scores] == [1, 2, 3]
    assert all(call["cache_enabled"] is True for call in calls)
    assert len({call["cache_path"] for call in calls}) == 3
