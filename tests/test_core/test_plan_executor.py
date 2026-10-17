from __future__ import annotations

from collections import deque

from sage.core.orchestrator import RunConfig, SAGECoreOrchestrator
from sage.core.plan_executor import ExecState, PlanExecutor


class _FakeKG:
    def __init__(self):
        self.nodes = {}
        self.applied = []

    def apply_observations(self, observations):
        self.applied.append(list(observations))


class _FakeEvidence:
    def __init__(self):
        self.records = []
        self.claims = []
        self._n = 0

    def add(self, step, result, observations):
        self._n += 1
        record = {"evidence_id": f"evi-{self._n:04d}", "step": step, "observations": observations}
        self.records.append(record)
        return record

    def add_claims(self, claims):
        self.claims.extend(claims)


class _FakePolicy:
    def __init__(self, allow=True):
        self._allow = allow

    def allow(self, step, profile, force):
        return self._allow


class _FakeScheduler:
    def __init__(self):
        self.recorded = []

    def record(self, tool, exit_code):
        self.recorded.append((tool, exit_code))

    def schedule(self, steps, profile):
        return list(steps)


class _FakeRuntime:
    def __init__(self):
        self.executed = []

    def execute(self, step, manifest):
        self.executed.append(step.get("tool"))
        return {
            "runner": "builtin",
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
            "observations": [{"type": "endpoint", "value": "/api", "confidence": 0.6}],
        }


class _ScriptedPlanner:
    """Emits a single follow-up step after the first executed step, then nothing."""

    def __init__(self, followups):
        self._followups = list(followups)

    def ingest_result(self, step, result):
        return list(result.get("observations", []))

    def self_correct(self, *args, **kwargs):
        if self._followups:
            return [self._followups.pop(0)]
        return []


def _make_executor(*, kg, evidence, policy, scheduler, planner, runtime):
    return PlanExecutor(
        kg=kg,
        evidence=evidence,
        policy=policy,
        scheduler=scheduler,
        planner=planner,
        runtime=runtime,
        profile="safe",
        step_signature=SAGECoreOrchestrator._step_signature,
        is_multi_instance_tool=SAGECoreOrchestrator._is_multi_instance_tool,
        build_claims=SAGECoreOrchestrator._build_claims,
        write_snapshot=lambda **kwargs: None,
        sync_latest_dir=lambda **kwargs: None,
        summarize_run_logs=SAGECoreOrchestrator._summarize_run_logs,
    )


def test_plan_executor_drains_plan_and_appends_followups(tmp_path):
    kg, evidence, scheduler, runtime = _FakeKG(), _FakeEvidence(), _FakeScheduler(), _FakeRuntime()
    planner = _ScriptedPlanner(followups=[{"tool": "katana", "target": "http://example.com", "params": {}}])
    executor = _make_executor(
        kg=kg, evidence=evidence, policy=_FakePolicy(allow=True),
        scheduler=scheduler, planner=planner, runtime=runtime,
    )
    state = ExecState(
        plan=deque([{"tool": "httpx", "target": "http://example.com", "params": {}}]),
        run_logs=[],
    )

    executor.drain(
        state=state,
        cfg=RunConfig(),
        manifest={"tools": {}},
        max_concurrency=1,
        final_scope=[],
        signal_pack_names=["generic_web", "ctf_wargame", "api_exposure"],
        out_dir=tmp_path,
        target_root=tmp_path,
        snapshot_path=tmp_path / "snapshot.json",
        effective_instruction=lambda: "",
    )

    # both the original step and the planner follow-up were executed
    assert runtime.executed == ["httpx", "katana"]
    assert [r["step"]["tool"] for r in evidence.records] == ["httpx", "katana"]
    assert state.completed_tools == {"httpx", "katana"}
    assert not state.plan  # fully drained
    assert len(state.run_logs) == 2
    assert state.run_logs[0]["exit_code"] == 0
    # progress artifacts were written to out_dir
    assert (tmp_path / "runlog.json").exists()


def test_plan_executor_records_llm_funnel_counts(tmp_path):
    class _TracePlanner(_ScriptedPlanner):
        def self_correct(self, *args, **kwargs):
            self._last_llm_trace = {"called": 1, "proposed": 2,
                                    "rejected_evidence_refs": 1, "normalized": 1,
                                    "reviewed": 1}
            return super().self_correct(*args, **kwargs)

    state = ExecState(plan=deque([{"tool": "httpx", "target": "http://example.com", "params": {}}]),
                      run_logs=[])
    executor = _make_executor(
        kg=_FakeKG(), evidence=_FakeEvidence(), policy=_FakePolicy(),
        scheduler=_FakeScheduler(), planner=_TracePlanner(
            [{"tool": "katana", "target": "http://example.com", "params": {}}]),
        runtime=_FakeRuntime(),
    )
    executor.drain(
        state=state, cfg=RunConfig(), manifest={"tools": {}}, max_concurrency=1,
        final_scope=[], signal_pack_names=[], out_dir=tmp_path, target_root=tmp_path,
        snapshot_path=tmp_path / "snapshot.json", effective_instruction=lambda: "",
    )
    assert state.run_logs[0]["planner_trace"] == {
        "called": 1, "proposed": 2, "rejected_evidence_refs": 1, "normalized": 1,
        "reviewed": 1, "followups": 1, "enqueued": 1, "pruned": 0, "duplicate": 0,
    }


def test_plan_executor_records_policy_blocked_step(tmp_path):
    kg, evidence, scheduler, runtime = _FakeKG(), _FakeEvidence(), _FakeScheduler(), _FakeRuntime()
    executor = _make_executor(
        kg=kg, evidence=evidence, policy=_FakePolicy(allow=False),
        scheduler=scheduler, planner=_ScriptedPlanner(followups=[]), runtime=runtime,
    )
    state = ExecState(
        plan=deque([{"tool": "sqlmap", "target": "http://example.com", "params": {}}]),
        run_logs=[],
    )

    executor.drain(
        state=state,
        cfg=RunConfig(),
        manifest={"tools": {"sqlmap": {"policy": {"destructive": True}}}},
        max_concurrency=1,
        final_scope=[],
        signal_pack_names=["generic_web", "ctf_wargame", "api_exposure"],
        out_dir=tmp_path,
        target_root=tmp_path,
        snapshot_path=tmp_path / "snapshot.json",
        effective_instruction=lambda: "",
    )

    assert runtime.executed == []  # blocked before execution
    assert len(state.run_logs) == 1
    assert state.run_logs[0]["exit_code"] == 403
    assert state.run_logs[0]["reason"] == "policy_blocked"
    assert "sqlmap" in state.completed_tools


def test_plan_executor_prunes_targeted_probe_queue_after_confirmation(tmp_path):
    kg, evidence, scheduler = _FakeKG(), _FakeEvidence(), _FakeScheduler()

    class _ConfirmingRuntime(_FakeRuntime):
        def execute(self, step, manifest):
            self.executed.append(step.get("params", {}).get("param"))
            return {
                "runner": "builtin",
                "exit_code": 0,
                "stdout": "boolean oracle hit",
                "stderr": "",
                "observations": [
                    {
                        "type": "diff_finding",
                        "value": "BooleanInjection",
                        "status": "confirmed",
                        "confidence": 0.95,
                    }
                ],
            }

    runtime = _ConfirmingRuntime()
    executor = _make_executor(
        kg=kg,
        evidence=evidence,
        policy=_FakePolicy(allow=True),
        scheduler=scheduler,
        planner=_ScriptedPlanner(followups=[]),
        runtime=runtime,
    )
    steps = [
        {
            "tool": "differential_probe",
            "target": "http://example.com/item?id=1&category=a",
            "params": {"url": "http://example.com/item?id=1&category=a", "param": "id", "location": "query"},
        },
        {
            "tool": "differential_probe",
            "target": "http://example.com/item?id=1&category=a",
            "params": {"url": "http://example.com/item?id=1&category=a", "param": "category", "location": "query"},
        },
    ]
    state = ExecState(plan=deque(steps), run_logs=[])

    executor.drain(
        state=state,
        cfg=RunConfig(scan_mode="quick", instruction="confirm SQL injection", stop_on_confirmed=True),
        manifest={"tools": {"differential_probe": {"policy": {}}}},
        max_concurrency=1,
        final_scope=[],
        signal_pack_names=[],
        out_dir=tmp_path,
        target_root=tmp_path,
        snapshot_path=tmp_path / "snapshot.json",
        effective_instruction=lambda: "confirm SQL injection",
    )

    assert runtime.executed == ["id"]
    assert state.confirmed_families == {"sqli"}
    assert state.metrics["steps_pruned"] == 1
