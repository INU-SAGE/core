# cand-0003-http-127-0-0-1-64456-index-php
- class: XSS
- score: 0.875
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:64456/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from form_submit: admin

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017055435-574a9d](evidence/01_evi-20261017055435-574a9d.json) tool=form_submit score=0.7
- [evi-20261017055436-fba19b](evidence/02_evi-20261017055436-fba19b.json) tool=form_submit score=0.7
- [evi-20261017055436-f594d9](evidence/03_evi-20261017055436-f594d9.json) tool=form_submit score=0.7