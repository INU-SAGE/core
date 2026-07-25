from __future__ import annotations

from collections import deque
import threading

import pytest

from sage.core.orchestrator import RunConfig, SAGECoreOrchestrator
from sage.core.plan_executor import ExecState, PlanExecutor


class _KG:
    nodes: dict = {}

    def apply_observations(self, observations):
        return None


class _Evidence:
    def __init__(self):
        self._next_id = 0

    def add(self, step, result, observations):
        self._next_id += 1
        return {"evidence_id": f"evi-{self._next_id}"}

    def add_claims(self, claims):
        return None


class _Policy:
    def allow(self, step, profile, force):
        return True


class _Scheduler:
    def record(self, tool, exit_code):
        return None

    def schedule(self, steps, profile):
        return list(steps)


class _Planner:
    def ingest_result(self, step, result):
        return list(result.get("observations", []))

    def self_correct(self, *args, **kwargs):
        return []


class _WorkConservingRuntime:
    def __init__(self):
        self.slow_started = threading.Event()
        self.queued_started = threading.Event()
        self.slow_saw_queued = False
        self.flushes = 0

    def execute(self, step, manifest):
        tool = step["tool"]
        if tool == "slow":
            self.slow_started.set()
            self.slow_saw_queued = self.queued_started.wait(timeout=1)
        elif tool == "fast":
            assert self.slow_started.wait(timeout=1)
        elif tool == "queued":
            self.queued_started.set()
        return {
            "runner": "test",
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "observations": [],
            "duration_ms": 2.5,
            "http_requests": 1,
            "http_response_bytes": 4,
        }

    def flush_cache(self):
        self.flushes += 1


def test_plan_executor_refills_free_slot_before_slow_peer_finishes(tmp_path):
    runtime = _WorkConservingRuntime()
    executor = PlanExecutor(
        kg=_KG(),
        evidence=_Evidence(),
        policy=_Policy(),
        scheduler=_Scheduler(),
        planner=_Planner(),
        runtime=runtime,
        profile="safe",
        step_signature=SAGECoreOrchestrator._step_signature,
        is_multi_instance_tool=SAGECoreOrchestrator._is_multi_instance_tool,
        build_claims=lambda step, evidence_id, observations: [],
        write_snapshot=lambda **kwargs: None,
        sync_latest_dir=lambda **kwargs: None,
        summarize_run_logs=lambda logs: "",
    )
    steps = [
        {"tool": "slow", "target": "repo", "params": {}},
        {"tool": "fast", "target": "repo", "params": {}},
        {"tool": "queued", "target": "repo", "params": {}},
    ]
    state = ExecState(plan=deque(steps), run_logs=[])

    executor.drain(
        state=state,
        cfg=RunConfig(),
        manifest={"tools": {}},
        max_concurrency=2,
        final_scope=[],
        signal_pack_names=[],
        out_dir=tmp_path,
        target_root=tmp_path,
        snapshot_path=tmp_path / "snapshot.json",
        effective_instruction=lambda: "",
    )

    assert runtime.slow_saw_queued is True
    assert len(state.run_logs) == 3
    assert all("queue_wait_ms" in item for item in state.run_logs)
    assert state.metrics["steps_completed"] == 3
    assert state.metrics["runner_ms"] == pytest.approx(7.5)
    assert state.metrics["http_requests"] == 3
    assert state.metrics["http_response_bytes"] == 12
    assert state.metrics["checkpoint_count"] == 1
    assert runtime.flushes == 1
