from sage.core.orchestrator import SAGECoreOrchestrator
from sage.handoff.store import HandoffStore


def _seed_vuln_evidence(orchestrator: SAGECoreOrchestrator) -> None:
    orchestrator.evidence.add(
        step={"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "url": "http://example.com/?q=x"}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "marker reflected", "stderr": ""},
        observations=[{"type": "vuln", "value": "xss", "confidence": 0.72}],
    )


def test_orchestrator_handoff_flow_saves_candidate_validation_plan_and_result(tmp_path):
    orchestrator = SAGECoreOrchestrator()
    _seed_vuln_evidence(orchestrator)

    class _StubRuntime:
        def execute(self, step, manifest):
            marker = "SAGE_MARKER" if "sage_marker" in step["params"]["url"] else "baseline"
            return {"runner": "builtin", "exit_code": 0, "stdout": f"Body:\n{marker}", "stderr": "", "observations": []}

    orchestrator.runtime = _StubRuntime()

    artifacts = orchestrator._write_handoff_artifacts(
        target="http://example.com",
        verification={"verdict": "pass", "final_score": 80, "reason": "likely reflected marker", "next_actions": []},
        handoff_dir=tmp_path / "handoff",
        no_auto_poc=False,
    )

    finding_dir = tmp_path / "handoff" / "SAGE-FINDING-0001"
    assert artifacts[0]["poc_gate"] == "allowed"
    assert (finding_dir / "01_candidate.md").exists()
    assert (finding_dir / "02_validation.md").exists()
    assert (finding_dir / "03_poc_plan.md").exists()
    assert (finding_dir / "04_poc_result.md").exists()
    assert (finding_dir / "evidence" / "diff.txt").exists()


def test_orchestrator_handoff_blocked_validation_does_not_write_poc_plan(tmp_path):
    orchestrator = SAGECoreOrchestrator()
    _seed_vuln_evidence(orchestrator)

    artifacts = orchestrator._write_handoff_artifacts(
        target="http://example.com",
        verification={"verdict": "fail", "final_score": 40, "reason": "missing proof", "next_actions": ["collect diff"]},
        handoff_dir=tmp_path / "handoff",
        no_auto_poc=False,
    )

    finding_dir = tmp_path / "handoff" / "SAGE-FINDING-0001"
    assert artifacts[0]["poc_gate"] == "needs_human_approval"
    assert not (finding_dir / "03_poc_plan.md").exists()


def test_orchestrator_wargame_mode_allows_inconclusive_scoped_poc(tmp_path):
    orchestrator = SAGECoreOrchestrator()
    _seed_vuln_evidence(orchestrator)

    class _StubRuntime:
        def execute(self, step, manifest):
            body = "flag{demo}" if "sage_marker" in step["params"]["url"] else "baseline"
            return {"runner": "builtin", "exit_code": 0, "stdout": f"Body:\n{body}", "stderr": "", "observations": []}

    orchestrator.runtime = _StubRuntime()

    artifacts = orchestrator._write_handoff_artifacts(
        target="http://example.com",
        verification={"verdict": "fail", "final_score": 40, "reason": "needs exploit", "next_actions": ["capture flag"]},
        handoff_dir=tmp_path / "handoff",
        no_auto_poc=False,
        wargame_mode=True,
    )

    result_text = (tmp_path / "handoff" / "SAGE-FINDING-0001" / "04_poc_result.md").read_text(encoding="utf-8")
    assert artifacts[0]["poc_gate"] == "allowed"
    assert "result: confirmed" in result_text


def test_orchestrator_extracts_reflection_candidate_without_direct_vuln(tmp_path):
    orchestrator = SAGECoreOrchestrator()
    orchestrator.evidence.add(
        step={
            "tool": "http_request",
            "target": "http://example.com/search",
            "params": {"method": "GET", "url": "http://example.com/search?q=needle", "params": {"q": "needle"}},
        },
        result={"runner": "builtin", "exit_code": 0, "stdout": "Body:\nneedle", "stderr": ""},
        observations=[
            {"type": "parameter", "value": "q", "confidence": 0.8},
            {"type": "reflection", "value": "needle", "confidence": 0.85},
        ],
    )

    candidates = orchestrator._extract_handoff_candidates("http://example.com/search", store=HandoffStore(tmp_path / "handoff"))

    assert len(candidates) == 1
    assert candidates[0].vuln_class == "XSS"
    assert candidates[0].affected_surface.parameter == "q"


def test_orchestrator_extracts_multiple_distinct_candidates(tmp_path):
    orchestrator = SAGECoreOrchestrator()
    orchestrator.evidence.add(
        step={"tool": "http_request", "target": "http://example.com/command", "params": {"method": "GET", "url": "http://example.com/command?host=x"}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "uid=1000 gid=1000", "stderr": ""},
        observations=[{"type": "capability", "value": "shell_command_execution", "confidence": 0.95}],
    )
    orchestrator.evidence.add(
        step={"tool": "http_request", "target": "http://example.com/graphql", "params": {"method": "GET", "url": "http://example.com/graphql"}},
        result={"runner": "builtin", "exit_code": 0, "stdout": '{"__schema":{}}', "stderr": ""},
        observations=[{"type": "api_finding", "value": "graphql_response_hint", "confidence": 0.76}],
    )

    candidates = orchestrator._extract_handoff_candidates("http://example.com", store=HandoffStore(tmp_path / "handoff"))
    classes = {candidate.vuln_class for candidate in candidates}

    assert {"RCE", "InfoLeak"}.issubset(classes)
    assert [candidate.id for candidate in candidates] == ["SAGE-FINDING-0001", "SAGE-FINDING-0002"]
