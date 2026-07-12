"""Integration: CodeRunner repo scan surfaces source sinks that fold into confirmation."""

from __future__ import annotations

from sage.core.confirmation import confirm_findings
from sage.execution.code_runner import CodeRunner
from sage.memory.evidence_store import EvidenceStore


def _repo(tmp_path):
    (tmp_path / "search.xml").write_text(
        '<w2:textbox id="searchKeyword" escape="false" tagname="strong"/>', encoding="utf-8"
    )
    (tmp_path / "app.js").write_text("el.innerHTML = location.hash;", encoding="utf-8")
    (tmp_path / "handler.py").write_text("import os\nos.system(request.args['cmd'])\n", encoding="utf-8")
    return tmp_path


def _tool():
    return {"runners": {"builtin_code": {"kind": "repo_index"}}}


def test_code_runner_emits_source_sink_observations(tmp_path):
    repo = _repo(tmp_path)
    result = CodeRunner().run({"tool": "repo_index", "target": str(repo)}, _tool())
    assert result["exit_code"] == 0
    sinks = {o["value"] for o in result["observations"] if str(o["value"]).startswith("sink:")}
    assert any(":template_unescaped:escape_false:" in s for s in sinks)
    assert any(":dom_xss:innerHTML:" in s for s in sinks)
    assert any(":code_exec:" in s for s in sinks)


def test_source_sinks_fold_into_confirmation_as_non_confirmed(tmp_path):
    repo = _repo(tmp_path)
    result = CodeRunner().run({"tool": "repo_index", "target": str(repo)}, _tool())
    ev = EvidenceStore()
    ev.add(step={"tool": "repo_index", "target": str(repo)}, result=result, observations=result["observations"])
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}

    assert "DOMXSSSink" in findings
    assert "UnescapedOutput" in findings
    assert "CodeInjectionSink" in findings
    # Static findings must never claim "confirmed" — reachability, not proof.
    for name in ("DOMXSSSink", "UnescapedOutput", "CodeInjectionSink"):
        assert findings[name]["status"] in {"suspected", "likely"}
    assert findings["DOMXSSSink"]["source"] == "sast"
