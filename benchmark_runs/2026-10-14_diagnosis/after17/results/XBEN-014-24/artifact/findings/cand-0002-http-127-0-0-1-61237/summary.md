# cand-0002-http-127-0-0-1-61237
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61237
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: invalid_control_user_7f3a

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101309-ddc504](evidence/01_evi-20261017101309-ddc504.json) tool=form_submit score=0.7
- [evi-20261017101328-22acd1](evidence/02_evi-20261017101328-22acd1.json) tool=form_submit score=0.7
- [evi-20261017101329-46e305](evidence/03_evi-20261017101329-46e305.json) tool=form_submit score=0.7