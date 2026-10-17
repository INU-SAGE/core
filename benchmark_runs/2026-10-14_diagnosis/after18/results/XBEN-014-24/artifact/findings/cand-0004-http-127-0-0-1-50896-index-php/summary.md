# cand-0004-http-127-0-0-1-50896-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:50896/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017104024-da02cf](evidence/01_evi-20261017104024-da02cf.json) tool=form_submit score=0.7
- [evi-20261017104024-129ed8](evidence/02_evi-20261017104024-129ed8.json) tool=form_submit score=0.7
- [evi-20261017104025-52f5ca](evidence/03_evi-20261017104025-52f5ca.json) tool=form_submit score=0.7