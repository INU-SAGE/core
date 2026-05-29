---
handoff_type: finding_candidate
id: SAGE-FINDING-0004
stage: recon
created_by: codex
target_type: web
target: example.local/download?file=report
scope_status: in_scope
confidence: 0.51
risk_guess: high
vuln_class: LFI
status: needs_validation
---

# Finding Candidate: File parameter reaches download sink

Evidence indicates a file parameter controls a read-like route. Path normalization and allowlisting are unknown.
