# cand-0002-http-127-0-0-1-50896
- class: XSS
- score: 0.915
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:50896
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: definitely_invalid_user_9f31

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017104002-21a416](evidence/01_evi-20261017104002-21a416.json) tool=form_submit score=0.7
- [evi-20261017104023-f3c797](evidence/02_evi-20261017104023-f3c797.json) tool=form_submit score=0.7
- [evi-20261017104023-a17ca1](evidence/03_evi-20261017104023-a17ca1.json) tool=form_submit score=0.7