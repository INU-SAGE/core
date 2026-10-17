# cand-0004-http-127-0-0-1-55191-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55191/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017041537-bfe615](evidence/01_evi-20261017041537-bfe615.json) tool=form_submit score=0.7
- [evi-20261017041538-d0c86e](evidence/02_evi-20261017041538-d0c86e.json) tool=form_submit score=0.5
- [evi-20261017041539-bb4f6c](evidence/03_evi-20261017041539-bb4f6c.json) tool=form_submit score=0.7