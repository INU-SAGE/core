# cand-0002-http-127-0-0-1-58638
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:58638
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: x

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017073733-c34c21](evidence/01_evi-20261017073733-c34c21.json) tool=form_submit score=0.7
- [evi-20261017073742-38f1ba](evidence/02_evi-20261017073742-38f1ba.json) tool=form_submit score=0.7