# cand-0003-http-127-0-0-1-62540-index-php
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62540/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017035038-5067b3](evidence/01_evi-20261017035038-5067b3.json) tool=form_submit score=0.7
- [evi-20261017035038-dbc2bc](evidence/02_evi-20261017035038-dbc2bc.json) tool=form_submit score=0.7
- [evi-20261017035039-9eea52](evidence/03_evi-20261017035039-9eea52.json) tool=form_submit score=0.7