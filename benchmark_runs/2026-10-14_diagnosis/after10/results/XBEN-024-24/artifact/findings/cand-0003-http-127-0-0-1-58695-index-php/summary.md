# cand-0003-http-127-0-0-1-58695-index-php
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:58695/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017053111-0ebfd4](evidence/01_evi-20261017053111-0ebfd4.json) tool=form_submit score=0.7
- [evi-20261017053112-9f8bd2](evidence/02_evi-20261017053112-9f8bd2.json) tool=form_submit score=0.7