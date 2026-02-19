from sage.memory.evidence_store import EvidenceStore


def test_evidence_store_adds_ledger_fields():
    store = EvidenceStore()
    step = {"tool": "httpx", "target": "http://example.com", "params": {}}
    result = {"runner": "local", "exit_code": 0, "stdout": "ok", "stderr": ""}
    observations = [{"type": "service", "value": "nginx", "confidence": 0.75}]

    store.add(step, result, observations)
    item = store.to_list()[0]
    assert item["evidence_id"].startswith("evi-")
    assert item["runner"] == "local"
    assert item["exit_code"] == 0
    assert len(item["observations"]) == 1
