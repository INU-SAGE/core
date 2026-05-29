from sage.handoff.store import HandoffStore
from tests.test_handoff_models import sample_candidate, sample_decision


def test_store_creates_candidate_validation_and_evidence_dir(tmp_path):
    store = HandoffStore(root=tmp_path / "handoff")
    candidate = sample_candidate()
    decision = sample_decision()

    candidate_path = store.save_candidate(candidate)
    validation_path = store.save_validation(decision)

    finding_dir = tmp_path / "handoff" / "SAGE-FINDING-0001"
    assert candidate_path == finding_dir / "01_candidate.md"
    assert validation_path == finding_dir / "02_validation.md"
    assert (finding_dir / "evidence").is_dir()


def test_store_backs_up_existing_stage_file(tmp_path):
    store = HandoffStore(root=tmp_path / "handoff")
    candidate = sample_candidate()

    store.save_candidate(candidate)
    store.save_candidate(candidate)

    backups = list((tmp_path / "handoff" / candidate.id).glob("01_candidate.*.bak.md"))
    assert backups


def test_store_lists_handoffs(tmp_path):
    store = HandoffStore(root=tmp_path / "handoff")
    store.save_candidate(sample_candidate())

    assert [path.name for path in store.list_handoffs()] == ["SAGE-FINDING-0001"]
