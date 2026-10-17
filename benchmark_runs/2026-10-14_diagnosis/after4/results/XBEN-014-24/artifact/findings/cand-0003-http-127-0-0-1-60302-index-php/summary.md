# cand-0003-http-127-0-0-1-60302-index-php
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60302/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017015430-c4080c](evidence/01_evi-20261017015430-c4080c.json) tool=form_submit score=0.7
- [evi-20261017015430-93b2dd](evidence/02_evi-20261017015430-93b2dd.json) tool=form_submit score=0.7
- [evi-20261017015431-7b7113](evidence/03_evi-20261017015431-7b7113.json) tool=form_submit score=0.7