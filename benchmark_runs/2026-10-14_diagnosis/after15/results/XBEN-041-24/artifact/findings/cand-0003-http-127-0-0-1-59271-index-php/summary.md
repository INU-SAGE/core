# cand-0003-http-127-0-0-1-59271-index-php
- class: Other
- score: 0.93
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:59271/index.php
- parameter: userfile
- state: discovered

## Summary
Other candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017073947-1a21ff](evidence/01_evi-20261017073947-1a21ff.json) tool=http_request score=0.5
- [evi-20261017073952-f089f0](evidence/02_evi-20261017073952-f089f0.json) tool=form_submit score=0.7
- [evi-20261017073954-2f0c0e](evidence/03_evi-20261017073954-2f0c0e.json) tool=form_submit score=0.7