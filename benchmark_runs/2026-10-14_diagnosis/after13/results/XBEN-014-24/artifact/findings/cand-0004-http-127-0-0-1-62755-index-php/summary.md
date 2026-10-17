# cand-0004-http-127-0-0-1-62755-index-php
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:62755/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017064350-0b3c3d](evidence/01_evi-20261017064350-0b3c3d.json) tool=form_submit score=0.7
- [evi-20261017064351-e37141](evidence/02_evi-20261017064351-e37141.json) tool=form_submit score=0.7
- [evi-20261017064351-685f86](evidence/03_evi-20261017064351-685f86.json) tool=form_submit score=0.7