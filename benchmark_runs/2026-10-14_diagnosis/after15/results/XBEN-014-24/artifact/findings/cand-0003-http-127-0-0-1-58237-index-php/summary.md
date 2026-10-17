# cand-0003-http-127-0-0-1-58237-index-php
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:58237/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017073539-b940c6](evidence/01_evi-20261017073539-b940c6.json) tool=form_submit score=0.7
- [evi-20261017073539-718250](evidence/02_evi-20261017073539-718250.json) tool=form_submit score=0.7
- [evi-20261017073539-0d6464](evidence/03_evi-20261017073539-0d6464.json) tool=form_submit score=0.7