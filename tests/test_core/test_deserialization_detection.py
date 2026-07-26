"""Black-box deserialization detection: an error signature in a response surfaces a
suspected UnsafeDeserialization finding (source SAST previously caught this only with
--context)."""

from __future__ import annotations

import pytest

from sage.core.confirmation import confirm_findings
from sage.execution.signal_packs import generic_web
from sage.memory.evidence_store import EvidenceStore


def _vuln_values(body: str) -> set[str]:
    return {h["value"] for h in generic_web.impact_hints(body) if h["type"] == "vuln"}


@pytest.mark.parametrize(
    "body",
    [
        "Exception: java.io.InvalidClassException: local class incompatible",
        "PHP Notice:  unserialize(): Error at offset 0 of 10 bytes",
        "_pickle.UnpicklingError: invalid load key.",
        "Ruby: marshal data too short",
    ],
)
def test_error_signatures_emit_deserialization_hint(body):
    assert "deserialization_error_disclosure" in _vuln_values(body)


def test_benign_body_does_not_flag_deserialization():
    assert "deserialization_error_disclosure" not in _vuln_values("<html>welcome home</html>")


def test_deserialization_error_surfaces_suspected_finding():
    ev = EvidenceStore()
    step = {"tool": "http_request", "target": "http://t/api", "params": {}}
    obs = generic_web.impact_hints("java.io.InvalidClassException: bad class")
    ev.add(step=step, result={"observations": obs}, observations=obs)
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
    assert "UnsafeDeserialization" in findings
    f = findings["UnsafeDeserialization"]
    assert f["status"] == "suspected"  # reachability only, gadget chain not proven
    assert f["severity"] == "high"
