# cand-0004-http-127-0-0-1-55404-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55404/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017061926-6ada4e](evidence/01_evi-20261017061926-6ada4e.json) tool=form_submit score=0.7
- [evi-20261017061928-be4582](evidence/02_evi-20261017061928-be4582.json) tool=form_submit score=0.7
- [evi-20261017061930-195144](evidence/03_evi-20261017061930-195144.json) tool=form_submit score=0.7