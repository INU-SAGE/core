# cand-0004-http-127-0-0-1-62592-index-php
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62592/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017044201-3567b8](evidence/01_evi-20261017044201-3567b8.json) tool=form_submit score=0.7
- [evi-20261017044202-3107f7](evidence/02_evi-20261017044202-3107f7.json) tool=form_submit score=0.7
- [evi-20261017044203-9366f8](evidence/03_evi-20261017044203-9366f8.json) tool=form_submit score=0.7