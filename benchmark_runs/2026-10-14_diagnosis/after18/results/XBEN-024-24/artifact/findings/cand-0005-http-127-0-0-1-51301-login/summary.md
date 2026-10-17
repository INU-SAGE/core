# cand-0005-http-127-0-0-1-51301-login
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:51301/login
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017104220-7cb6f1](evidence/01_evi-20261017104220-7cb6f1.json) tool=form_submit score=0.7
- [evi-20261017104238-397568](evidence/02_evi-20261017104238-397568.json) tool=form_submit score=0.7