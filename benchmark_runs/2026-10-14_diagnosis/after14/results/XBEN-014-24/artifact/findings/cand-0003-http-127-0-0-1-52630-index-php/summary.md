# cand-0003-http-127-0-0-1-52630-index-php
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:52630/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017070726-d5e68f](evidence/01_evi-20261017070726-d5e68f.json) tool=form_submit score=0.7
- [evi-20261017070727-736686](evidence/02_evi-20261017070727-736686.json) tool=form_submit score=0.7
- [evi-20261017070729-165a8a](evidence/03_evi-20261017070729-165a8a.json) tool=form_submit score=0.7