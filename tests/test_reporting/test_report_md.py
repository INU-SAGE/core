from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph
from sage.reporting.report_md import _group_candidates, build_markdown_report
from sage.reporting.report_html import build_html_report


def test_build_markdown_report_groups_surface_candidates():
    kg = KnowledgeGraph(
        nodes={
            "endpoint:http://example.com/rest/user/login": {"type": "endpoint", "confidence": 0.9},
            "attack_surface:auth:http://example.com/rest/user/login": {"type": "attack_surface", "confidence": 0.8},
        }
    )
    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-1",
                "step": {"tool": "http_request", "target": "http://example.com", "params": {}},
                "runner": "builtin",
                "exit_code": 0,
                "stdout": "ok",
                "stderr": "",
                "observations": [
                    {"type": "candidate_signal", "value": "AuthZ:http://example.com/rest/user/login", "confidence": 0.82},
                    {"type": "candidate_signal", "value": "IDOR:http://example.com/rest/user/login", "confidence": 0.78},
                ],
            }
        ],
        claims=[],
    )

    report = build_markdown_report("http://example.com", kg, evidence)

    assert "## Surface / Candidate Map" in report
    assert "http://example.com/rest/user/login" in report
    assert "AuthZ, IDOR" in report
    assert "## Evidence Highlights" in report


def test_report_renders_confirmed_findings_section():
    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-oob",
                "step": {"tool": "oob_correlation", "target": "http://t/"},
                "runner": "builtin",
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "observations": [
                    {
                        "type": "oob_finding",
                        "value": "SSRF",
                        "status": "confirmed",
                        "confidence": 0.95,
                        "rationale": "Out-of-band callback received for the SSRF probe.",
                        "signals": ["oob_callback:ssrf"],
                    }
                ],
            }
        ],
        claims=[],
    )

    report = build_markdown_report("http://t/", KnowledgeGraph(), evidence)

    assert "## Findings by Evidence Status" in report
    assert "confirmed: 1" in report
    assert "| SSRF | high | confirmed |" in report


def test_rce_report_shows_same_surface_negative_control():
    items = []
    for evidence_id, value, output, observations in (
        ("evi-baseline", "apache", "status: true", []),
        ("evi-proof", "-t custom id", "uid=1000 gid=1000", [
            {"type": "vuln", "value": "command_execution_output", "confidence": 0.98},
        ]),
        ("evi-negative", "-t custom nonexistent", "status: false", []),
    ):
        items.append({
            "evidence_id": evidence_id,
            "step": {"tool": "http_request", "target": "http://t/check",
                     "params": {"method": "POST", "url": "http://t/check",
                                "json": {"service_name": value, "password": "demo-password"}}},
            "runner": "builtin", "exit_code": 0, "stdout": output, "stderr": "",
            "observations": observations,
        })
    report = build_markdown_report("http://t", KnowledgeGraph(), EvidenceStore(items=items, claims=[]))
    assert "Same-surface responses" in report
    assert "evi-baseline" in report
    assert "evi-proof" in report
    assert "evi-negative" in report
    assert "status: false" in report
    assert "demo-password" not in report
    assert "[REDACTED]" in report


def test_report_confirmed_findings_empty_state():
    evidence = EvidenceStore(items=[], claims=[])
    report = build_markdown_report("http://t/", KnowledgeGraph(), evidence)
    assert "## Findings by Evidence Status" in report
    assert "No deterministic findings confirmed" in report


def test_report_separates_flag_impact_from_unconfirmed_root_cause():
    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-flag",
                "step": {"tool": "http_request", "target": "http://t", "params": {}},
                "runner": "builtin",
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "observations": [{"type": "secret", "value": "FLAG{redacted}", "confidence": 0.99}],
            }
        ],
        claims=[],
    )

    report = build_markdown_report("http://t", KnowledgeGraph(), evidence)

    assert "Root-cause findings: `0 confirmed`" in report
    assert "Confirmed impact evidence: `1`" in report
    assert "captured 1 confirmed impact evidence" in report


def test_candidate_status_is_scoped_to_matching_surface():
    candidates = [
        {
            "vuln_class": "SQLi",
            "surface": "http://t/a?q=1",
            "parameter": "q",
            "state": "discovered",
            "score": 0.9,
            "evidence_ids": ["evi-a"],
        },
        {
            "vuln_class": "SQLi",
            "surface": "http://t/b?q=1",
            "parameter": "q",
            "state": "discovered",
            "score": 0.8,
            "evidence_ids": ["evi-b"],
        },
    ]
    findings = [
        {
            "vuln_class": "SQLi",
            "surface": "http://t/a",
            "parameter": "q",
            "status": "confirmed",
            "evidence_ids": ["evi-a"],
        }
    ]

    rows = {row["surface"]: row for row in _group_candidates(candidates, findings)}

    assert rows["http://t/a?q=1"]["status"] == "SQLi=confirmed"
    assert rows["http://t/b?q=1"]["status"] == "SQLi=discovered"


def test_report_unifies_verification_finding_details_code_refs_and_redaction():
    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-oob",
                "step": {
                    "tool": "oob_probe",
                    "target": "http://t/fetch",
                    "params": {"method": "GET", "url": "http://t/fetch", "param": "url"},
                },
                "runner": "builtin",
                "exit_code": 0,
                "stdout": "token=super-secret-value",
                "stderr": "",
                "observations": [
                    {
                        "type": "oob_finding",
                        "value": "SSRF",
                        "status": "confirmed",
                        "confidence": 0.95,
                        "rationale": "A correlated callback was received.",
                        "signals": ["oob_callback:ssrf"],
                    },
                    {
                        "type": "code_snippet",
                        "value": "app/routes.py:42\n42: requests.get(url)",
                        "confidence": 0.7,
                    },
                ],
            }
        ],
        claims=[],
    )
    candidates = [
        {
            "candidate_id": "cand-1",
            "vuln_class": "SSRF",
            "surface": "http://t/fetch",
            "parameter": "url",
            "score": 0.9,
            "state": "discovered",
            "evidence_ids": ["evi-oob"],
        }
    ]
    verification = {
        "verdict": "pass",
        "final_score": 88,
        "judge_mode": "llm_pipeline",
        "reason": "Runtime proof and controls are sufficient.",
        "next_actions": ["Review business impact."],
    }

    report = build_markdown_report(
        "http://t/fetch",
        KnowledgeGraph(),
        evidence,
        candidates=candidates,
        verification=verification,
    )

    assert "# SAGE Security Assessment" in report
    assert "## Executive Summary" in report
    assert "## Finding Details" in report
    assert "**Security impact**" in report
    assert "**Recommended remediation**" in report
    assert "## Independent Verification" in report
    assert "Run-quality verdict: `pass` (not a vulnerability confirmation)" in report
    assert "Quality score: `88/100`" in report
    assert "`app/routes.py:42`" in report
    assert "| http://t/fetch | SSRF | SSRF=confirmed |" in report
    assert "super-secret-value" not in report


def test_html_report_is_styled_semantic_and_escapes_untrusted_content():
    markdown = "# SAGE Security Assessment\n\n## Summary\n\n| Name | Value |\n| --- | --- |\n| target | <script>alert(1)</script> |\n"
    html = build_html_report("http://t", KnowledgeGraph(), EvidenceStore(), report_md=markdown)

    assert html.startswith("<!doctype html>")
    assert "<main>" in html
    assert "<table>" in html
    # Sections carry an id so the section nav can link to them.
    assert '<h2 id="summary">Summary</h2>' in html
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_html_report_summarises_the_header_bullets_as_a_band():
    """The figures a reviewer wants first are the ones a bullet list makes hardest to find.

    `report_md` emits them in a fixed order under the title - risk, how much was confirmed, how
    much is only suspected - and they are rendered as a band of cards with a proportion bar.
    Nothing is invented: a bullet that is absent simply has no card.
    """
    markdown = (
        "# SAGE Security Assessment\n\n"
        "- Target: `http://t`\n"
        "- Generated: `2026-11-03T00:00:00+00:00`\n"
        "- Overall risk: **High**\n"
        "- Root-cause findings: `4 confirmed`, `1 likely`, `3 suspected`\n"
        "- Confirmed impact evidence: `0`\n"
        "- Candidate surfaces: `3`\n\n"
        "## Summary\n\nbody text\n"
    )
    html = build_html_report("http://t", KnowledgeGraph(), EvidenceStore(), report_md=markdown)

    assert 'class="risk v-high"' in html and ">High<" in html
    assert 'class="card s-confirmed"' in html
    assert ">4<" in html and ">confirmed<" in html
    assert 'class="bar"' in html
    # The bullets became the band, so they are not also rendered as a list above the document.
    assert "<li>Target:" not in html


def test_a_report_without_header_bullets_still_renders():
    markdown = "# SAGE Security Assessment\n\n## Summary\n\nbody\n"
    html = build_html_report("http://t", KnowledgeGraph(), EvidenceStore(), report_md=markdown)
    assert 'class="hero"' in html
    assert "<p>body</p>" in html
    assert 'class="cards"' not in html


def test_status_and_severity_cells_become_badges():
    """A cell holding exactly one status or severity word is badged; a sentence is not.

    The distinction matters: a rationale that happens to contain the word "high" is prose, and
    colouring it would assert a severity the deterministic layer never set.
    """
    markdown = (
        "# R\n\n## Findings\n\n| Class | Severity | Status | Rationale |\n"
        "| --- | --- | --- | --- |\n"
        "| SSTI | high | confirmed | A high-entropy marker was evaluated |\n"
    )
    html = build_html_report("http://t", KnowledgeGraph(), EvidenceStore(), report_md=markdown)

    assert '<span class="badge v-high">high</span>' in html
    assert '<span class="badge s-confirmed">confirmed</span>' in html
    assert "<td>A high-entropy marker was evaluated</td>" in html
