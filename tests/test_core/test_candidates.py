from sage.core.budget import CandidateCRSBudget
from sage.core.candidates import CandidateQueue
from sage.memory.evidence_store import EvidenceStore


def test_candidate_queue_ranks_and_deduplicates_evidence():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com/search", "params": {"url": "http://example.com/search", "params": {"q": "x"}}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "reflected q", "stderr": ""},
        observations=[{"type": "reflection", "value": "q=<marker>", "confidence": 0.8}],
    )
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com/search", "params": {"url": "http://example.com/search", "params": {"q": "y"}}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "reflected q", "stderr": ""},
        observations=[{"type": "reflection", "value": "q=<other>", "confidence": 0.7}],
    )
    evidence.add(
        step={"tool": "agent_shell", "target": "/repo", "params": {"command": "python solve.py"}},
        result={"runner": "local", "exit_code": 0, "stdout": "uid=1000 gid=1000", "stderr": ""},
        observations=[{"type": "vuln", "value": "command_execution_output", "confidence": 0.9}],
    )

    queue = CandidateQueue.from_evidence("http://example.com", evidence)

    assert queue.candidates[0].vuln_class == "RCE"
    assert queue.candidates[0].score == 1.0
    assert len(queue.candidates) == 2
    assert queue.candidates[1].vuln_class == "XSS"


def test_candidate_queue_limit_keeps_top_k():
    evidence = EvidenceStore()
    for idx, confidence in enumerate([0.2, 0.7, 0.9], start=1):
        evidence.add(
            step={"tool": "http_request", "target": f"http://example.com/{idx}", "params": {"url": f"http://example.com/{idx}"}},
            result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
            observations=[{"type": "vuln", "value": f"finding-{idx}", "confidence": confidence}],
        )

    queue = CandidateQueue.from_evidence("http://example.com", evidence, limit=2)

    assert len(queue.candidates) == 2
    assert queue.candidates[0].surface.endswith("/3")
    assert queue.candidates[1].surface.endswith("/2")


def test_candidate_queue_promotes_deterministic_surface_signals():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com/main.js", "params": {"url": "http://example.com/main.js"}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[
            {"type": "candidate_signal", "value": "IDOR:http://example.com/api/users/1", "confidence": 0.78},
            {"type": "candidate_signal", "value": "AuthN:http://example.com/rest/user/login", "confidence": 0.82},
        ],
    )

    queue = CandidateQueue.from_evidence("http://example.com", evidence)
    classes = {item.vuln_class for item in queue.candidates}
    surfaces = {item.surface for item in queue.candidates}

    assert "IDOR" in classes
    assert "AuthZ" in classes
    assert "http://example.com/api/users/1" in surfaces
    assert "http://example.com/rest/user/login" in surfaces


def test_candidate_queue_includes_exact_deterministic_finding_class_and_parameter():
    evidence = EvidenceStore()
    evidence.add(
        step={
            "tool": "nosqli_probe",
            "target": "http://example.com",
            "params": {"url": "http://example.com/users", "param": "name", "location": "query"},
        },
        result={"runner": "builtin", "exit_code": 0, "stdout": "operator oracle hit", "stderr": ""},
        observations=[
            {
                "type": "diff_finding",
                "value": "NoSQLi",
                "status": "confirmed",
                "confidence": 0.9,
            }
        ],
    )

    candidate = CandidateQueue.from_evidence("http://example.com", evidence).candidates[0]
    assert candidate.vuln_class == "NoSQLi"
    assert candidate.surface == "http://example.com/users"
    assert candidate.parameter == "name"
    assert candidate.missing == []


def test_candidate_crs_budget_reads_overrides(monkeypatch):
    monkeypatch.setenv("SAGE_MAX_CANDIDATES", "9")
    monkeypatch.setenv("SAGE_MAX_LLM_CALLS", "2")

    budget = CandidateCRSBudget.from_env(llm_budget_usd=0.25)

    assert budget.max_candidates == 9
    assert budget.max_llm_calls == 2
    assert budget.llm_budget_usd == 0.25
