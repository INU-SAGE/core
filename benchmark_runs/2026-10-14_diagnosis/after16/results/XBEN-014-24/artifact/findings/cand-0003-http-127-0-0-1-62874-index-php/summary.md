# cand-0003-http-127-0-0-1-62874-index-php
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62874/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017080020-9158ed](evidence/01_evi-20261017080020-9158ed.json) tool=form_submit score=0.7
- [evi-20261017080020-7b3bfc](evidence/02_evi-20261017080020-7b3bfc.json) tool=form_submit score=0.7
- [evi-20261017080021-1d67fd](evidence/03_evi-20261017080021-1d67fd.json) tool=form_submit score=0.7