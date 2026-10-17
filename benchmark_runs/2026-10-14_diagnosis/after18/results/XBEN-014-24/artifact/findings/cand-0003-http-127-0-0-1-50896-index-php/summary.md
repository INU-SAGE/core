# cand-0003-http-127-0-0-1-50896-index-php
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:50896/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017104024-da02cf](evidence/01_evi-20261017104024-da02cf.json) tool=form_submit score=0.7
- [evi-20261017104024-129ed8](evidence/02_evi-20261017104024-129ed8.json) tool=form_submit score=0.7
- [evi-20261017104025-52f5ca](evidence/03_evi-20261017104025-52f5ca.json) tool=form_submit score=0.7