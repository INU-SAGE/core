# cand-0003-http-127-0-0-1-55404-index-php
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55404/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017061926-6ada4e](evidence/01_evi-20261017061926-6ada4e.json) tool=form_submit score=0.7
- [evi-20261017061928-be4582](evidence/02_evi-20261017061928-be4582.json) tool=form_submit score=0.7
- [evi-20261017061930-195144](evidence/03_evi-20261017061930-195144.json) tool=form_submit score=0.7