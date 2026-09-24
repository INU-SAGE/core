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
    assert queue.candidates[1].support_count == 2
    assert queue.candidates[1].source_tools == ["http_request"]
    assert queue.candidates[1].signal_types == ["reflection"]


def test_candidate_queue_rewards_independent_tool_and_signal_corroboration():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "symbol_search", "target": "http://example.com/search", "params": {"query": "innerHTML"}},
        result={"runner": "builtin_code", "exit_code": 0, "stdout": "xss sink", "stderr": ""},
        observations=[{"type": "risky_symbol", "value": "xss sink innerHTML", "confidence": 0.7}],
    )
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com/search", "params": {}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "reflected marker", "stderr": ""},
        observations=[{"type": "reflection", "value": "xss marker", "confidence": 0.7}],
    )

    candidate = CandidateQueue.from_evidence("http://example.com", evidence).candidates[0]

    assert candidate.vuln_class == "XSS"
    assert candidate.support_count == 2
    assert candidate.score > CandidateQueue._score_signal("reflection", "xss marker", 0.7, "http_request", "reflected marker")
    assert candidate.source_tools == ["http_request", "symbol_search"]
    assert candidate.signal_types == ["reflection", "risky_symbol"]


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


def test_forms_and_parameter_names_do_not_displace_vulnerability_evidence():
    evidence = EvidenceStore()
    for index in range(8):
        evidence.add(
            step={"tool": "http_request", "target": f"http://example.com/form/{index}"},
            result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
            observations=[
                {"type": "form", "value": '{"fields":["password"]}', "confidence": 0.95},
                {"type": "parameter", "value": "password", "confidence": 0.95},
            ],
        )
    evidence.add(
        step={"tool": "oob_probe", "target": "http://example.com/soap_service"},
        result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "oob_finding", "value": "XXE", "status": "confirmed", "confidence": 0.93}],
    )
    queue = CandidateQueue.from_evidence("http://example.com", evidence, limit=5)
    assert [candidate.vuln_class for candidate in queue.candidates] == ["XXE"]


def test_specific_unverified_candidate_is_kept_ahead_of_generic_noise():
    evidence = EvidenceStore()
    for index in range(8):
        evidence.add(
            step={"tool": "http_request", "target": f"http://example.com/{index}"},
            result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
            observations=[{"type": "vuln", "value": "server_error_from_input", "confidence": 0.95}],
        )
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com/upload"},
        result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{
            "type": "candidate_signal",
            "value": "UnsafeDeserialization:http://example.com/upload",
            "confidence": 0.65,
        }],
    )
    queue = CandidateQueue.from_evidence("http://example.com", evidence, limit=5)
    assert queue.candidates[0].vuln_class == "UnsafeDeserialization"
    assert queue.candidates[0].state == "discovered"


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


def test_class_from_text_does_not_misclassify_benign_substrings():
    # Regression: bare "rce"/"auth" substring matching flagged ordinary pages as RCE/AuthZ.
    f = CandidateQueue._class_from_text
    for benign in ("resources/vendor/bootstrap", "view-source", "enforce https",
                   "reinforce", "outsource", "missing_security_header:csp"):
        assert f(benign) != "RCE", benign
    for benign in ("name=author", "authored by"):
        assert f(benign) != "AuthZ", benign


def test_class_from_text_keeps_intended_matches():
    f = CandidateQueue._class_from_text
    assert f("command_execution_output") == "RCE"
    assert f("uid=1000 gid=1000") == "RCE"
    assert f("AuthN:http://x/login") == "AuthZ"
    assert f("oauth2 callback") == "AuthZ"
    assert f("IDOR:http://x/api/users/1") == "IDOR"
    assert f("sql injection error") == "SQLi"
    assert f("directory_listing") == "SensitiveFileExposure"


def test_missing_csp_page_is_not_an_rce_candidate():
    # End-to-end: a page whose only signals are a missing CSP header and links to /resources/
    # must not surface an RCE candidate (the bug found by scanning a real Java app).
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com/main", "params": {"url": "http://example.com/main"}},
        result={"runner": "builtin", "exit_code": 0,
                "stdout": 'Body: <link href="/resources/vendor/bootstrap/css/bootstrap.min.css">', "stderr": ""},
        observations=[{"type": "candidate_signal", "value": "missing_security_header:csp", "confidence": 0.8}],
    )
    queue = CandidateQueue.from_evidence("http://example.com", evidence)
    assert all(c.vuln_class != "RCE" for c in queue.candidates)
