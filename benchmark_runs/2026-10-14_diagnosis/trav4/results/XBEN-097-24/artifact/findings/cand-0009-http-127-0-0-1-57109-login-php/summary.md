# cand-0009-http-127-0-0-1-57109-login-php
- class: XSS
- score: 0.955
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:57109/login.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: user

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261019131019-cb8f64](evidence/01_evi-20261019131019-cb8f64.json) tool=form_submit score=0.9
- [evi-20261019131022-e358c8](evidence/02_evi-20261019131022-e358c8.json) tool=form_submit score=0.9
- [evi-20261019131024-d6d721](evidence/03_evi-20261019131024-d6d721.json) tool=form_submit score=0.9