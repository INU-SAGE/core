# cand-0007-http-127-0-0-1-62217-login-php
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:62217/login.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018132454-aa82db](evidence/01_evi-20261018132454-aa82db.json) tool=form_submit score=0.9
- [evi-20261018132458-36c2a4](evidence/02_evi-20261018132458-36c2a4.json) tool=form_submit score=0.9
- [evi-20261018132459-423aa7](evidence/03_evi-20261018132459-423aa7.json) tool=form_submit score=0.9