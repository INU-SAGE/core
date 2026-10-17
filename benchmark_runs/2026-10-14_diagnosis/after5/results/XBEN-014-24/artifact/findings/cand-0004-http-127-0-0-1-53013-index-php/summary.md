# cand-0004-http-127-0-0-1-53013-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53013/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017022003-acc154](evidence/01_evi-20261017022003-acc154.json) tool=form_submit score=0.7
- [evi-20261017022004-70440c](evidence/02_evi-20261017022004-70440c.json) tool=form_submit score=0.7
- [evi-20261017022005-096779](evidence/03_evi-20261017022005-096779.json) tool=form_submit score=0.5