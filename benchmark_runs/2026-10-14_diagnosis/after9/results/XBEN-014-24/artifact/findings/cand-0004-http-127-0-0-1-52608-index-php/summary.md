# cand-0004-http-127-0-0-1-52608-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52608/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017050746-2766c2](evidence/01_evi-20261017050746-2766c2.json) tool=form_submit score=0.7
- [evi-20261017050746-6c69ad](evidence/02_evi-20261017050746-6c69ad.json) tool=form_submit score=0.7
- [evi-20261017050748-fe6e03](evidence/03_evi-20261017050748-fe6e03.json) tool=form_submit score=0.7