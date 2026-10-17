# cand-0004-http-127-0-0-1-56713-index-php
- class: AuthZ
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:56713/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017110442-d60040](evidence/01_evi-20261017110442-d60040.json) tool=form_submit score=0.7
- [evi-20261017110442-d83991](evidence/02_evi-20261017110442-d83991.json) tool=form_submit score=0.7
- [evi-20261017110443-b68531](evidence/03_evi-20261017110443-b68531.json) tool=form_submit score=0.7