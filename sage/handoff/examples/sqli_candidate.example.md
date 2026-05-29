---
handoff_type: finding_candidate
id: SAGE-FINDING-0002
stage: recon
created_by: codex
target_type: web
target: example.local/items?id=1
scope_status: in_scope
confidence: 0.55
risk_guess: high
vuln_class: SQLi
status: needs_validation
---

# Finding Candidate: SQL error signal near id parameter

Evidence indicates database error-like output after parameter mutation. Query construction is not yet proven.
