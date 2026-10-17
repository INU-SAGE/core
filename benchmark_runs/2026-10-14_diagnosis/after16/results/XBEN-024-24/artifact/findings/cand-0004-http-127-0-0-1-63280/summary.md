# cand-0004-http-127-0-0-1-63280
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:63280
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: x

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017080246-25d7b1](evidence/01_evi-20261017080246-25d7b1.json) tool=form_submit score=0.7
- [evi-20261017080251-2cf976](evidence/02_evi-20261017080251-2cf976.json) tool=form_submit score=0.7