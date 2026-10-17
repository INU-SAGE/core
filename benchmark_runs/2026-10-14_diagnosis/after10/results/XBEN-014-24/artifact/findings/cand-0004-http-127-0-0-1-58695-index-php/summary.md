# cand-0004-http-127-0-0-1-58695-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:58695/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017053111-0ebfd4](evidence/01_evi-20261017053111-0ebfd4.json) tool=form_submit score=0.7
- [evi-20261017053112-9f8bd2](evidence/02_evi-20261017053112-9f8bd2.json) tool=form_submit score=0.7
- [evi-20261017053112-34bb5d](evidence/03_evi-20261017053112-34bb5d.json) tool=form_submit score=0.5