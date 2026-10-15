# cand-0004-http-127-0-0-1-60075-index-php
- class: AuthZ
- score: 0.86
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:60075/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015124837-d5d3a5](evidence/01_evi-20261015124837-d5d3a5.json) tool=form_submit score=0.7
- [evi-20261015124837-aaee23](evidence/02_evi-20261015124837-aaee23.json) tool=form_submit score=0.7