# cand-0007-http-127-0-0-1-55541-login-php
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:55541/login.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018065041-dd97d8](evidence/01_evi-20261018065041-dd97d8.json) tool=form_submit score=0.9
- [evi-20261018065046-05ba75](evidence/02_evi-20261018065046-05ba75.json) tool=form_submit score=0.9
- [evi-20261018065046-50d913](evidence/03_evi-20261018065046-50d913.json) tool=form_submit score=0.9