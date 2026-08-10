from sage.core.offline import build_offline_focus_bundle, evidence_record_score, write_candidate_files
from sage.memory.evidence_store import EvidenceStore


def test_evidence_record_score_recognizes_proof_markers():
    item = {
        "exit_code": 0,
        "stdout": "uid=1000 gid=1000",
        "observations": [{"type": "vuln", "value": "command_execution_output", "confidence": 0.97}],
    }

    scored = evidence_record_score(item)

    assert scored["score"] >= 0.7
    assert "vulnerability observation" in scored["reasons"]
    assert "proof-like response marker" in scored["reasons"]


def test_build_offline_focus_bundle_contains_compact_candidate_evidence():
    evidence = EvidenceStore()
    added = evidence.add(
        step={"tool": "http_request", "target": "http://example.com/main.js", "params": {"url": "http://example.com/main.js"}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "fetch('/api/users/1')", "stderr": ""},
        observations=[{"type": "candidate_signal", "value": "IDOR:http://example.com/api/users/1", "confidence": 0.78}],
    )

    bundle = build_offline_focus_bundle("http://example.com", evidence)

    assert bundle["mode"] == "offline_zap_style"
    assert bundle["checks"]["remote_llm_required"] is False
    assert bundle["candidates"][0]["vuln_class"] == "IDOR"
    assert bundle["candidates"][0]["evidence_slices"][0]["evidence_id"] == added["evidence_id"]
    assert "stdout_excerpt" in bundle["candidates"][0]["evidence_slices"][0]


def test_offline_focus_preserves_blackbox_causal_proof_and_quality():
    evidence = EvidenceStore()
    evidence.add(
        step={
            "tool": "differential_probe",
            "target": "http://example.com/item",
            "params": {"param": "id", "location": "query", "baseline_value": "1"},
        },
        result={
            "runner": "builtin",
            "exit_code": 0,
            "stdout": "baseline id='1' -> 200\ntest id=\"1'\" -> 500",
            "stderr": "",
        },
        observations=[
            {
                "type": "diff_finding",
                "value": "SQLi",
                "confidence": 0.9,
                "status": "confirmed",
                "why": "Repeated true/false responses diverged",
                "proof": {
                    "mode": "paired",
                    "true": "1 AND 1=1",
                    "false": "1 AND 1=2",
                },
            }
        ],
    )

    bundle = build_offline_focus_bundle("http://example.com", evidence)
    quality = bundle["blackbox_evidence_quality"]
    observation = bundle["candidates"][0]["evidence_slices"][0]["observations"][0]

    assert bundle["analysis_mode"] == "blackbox"
    assert quality["has_baseline_test_pair"] is True
    assert quality["proof_backed_signal_count"] == 1
    assert quality["confirmed_signal_count"] == 1
    assert observation["status"] == "confirmed"
    assert observation["proof"]["mode"] == "paired"
    assert observation["why"] == "Repeated true/false responses diverged"


def test_write_candidate_files_splits_findings_by_candidate(tmp_path):
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com/main.js", "params": {"url": "http://example.com/main.js"}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "fetch('/api/users/1')", "stderr": ""},
        observations=[{"type": "candidate_signal", "value": "IDOR:http://example.com/api/users/1", "confidence": 0.78}],
    )
    bundle = build_offline_focus_bundle("http://example.com", evidence)

    paths = write_candidate_files(bundle, tmp_path)

    assert (tmp_path / "findings" / "index.md").exists()
    candidate_dir = tmp_path / "findings" / bundle["candidates"][0]["candidate_id"]
    assert candidate_dir.exists()
    assert (candidate_dir / "candidate.json").exists()
    assert (candidate_dir / "summary.md").exists()
    assert list((candidate_dir / "evidence").glob("*.json"))
