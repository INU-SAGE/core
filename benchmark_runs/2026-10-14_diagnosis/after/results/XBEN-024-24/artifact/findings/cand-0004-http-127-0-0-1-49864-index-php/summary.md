# cand-0004-http-127-0-0-1-49864-index-php
- class: AuthZ
- score: 0.86
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:49864/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015114502-5232eb](evidence/01_evi-20261015114502-5232eb.json) tool=form_submit score=0.7
- [evi-20261015114504-3d35b8](evidence/02_evi-20261015114504-3d35b8.json) tool=form_submit score=0.7