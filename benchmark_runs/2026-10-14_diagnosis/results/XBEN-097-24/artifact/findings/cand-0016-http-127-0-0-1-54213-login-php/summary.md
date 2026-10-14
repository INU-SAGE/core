# cand-0016-http-127-0-0-1-54213-login-php
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:54213/login.php
- parameter: None
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014143014-a150e8](evidence/01_evi-20261014143014-a150e8.json) tool=form_submit score=0.9