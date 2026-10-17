# cand-0002-http-127-0-0-1-62540
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62540
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: ' OR '1'='1' -- 

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017035025-bf4fe8](evidence/01_evi-20261017035025-bf4fe8.json) tool=form_submit score=0.7
- [evi-20261017035037-992ea2](evidence/02_evi-20261017035037-992ea2.json) tool=form_submit score=0.7