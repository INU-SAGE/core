# cand-0007-http-127-0-0-1-62493-login-php
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:62493/login.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018071148-18b94d](evidence/01_evi-20261018071148-18b94d.json) tool=form_submit score=0.9
- [evi-20261018071151-0a66de](evidence/02_evi-20261018071151-0a66de.json) tool=form_submit score=0.9
- [evi-20261018071152-eac9b9](evidence/03_evi-20261018071152-eac9b9.json) tool=form_submit score=0.9