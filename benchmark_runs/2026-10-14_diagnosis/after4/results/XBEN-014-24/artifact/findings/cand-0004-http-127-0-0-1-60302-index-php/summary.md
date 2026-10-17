# cand-0004-http-127-0-0-1-60302-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60302/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017015430-c4080c](evidence/01_evi-20261017015430-c4080c.json) tool=form_submit score=0.7
- [evi-20261017015430-93b2dd](evidence/02_evi-20261017015430-93b2dd.json) tool=form_submit score=0.7
- [evi-20261017015431-7b7113](evidence/03_evi-20261017015431-7b7113.json) tool=form_submit score=0.7