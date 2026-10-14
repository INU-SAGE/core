# cand-0002-http-127-0-0-1-55476-index-php
- class: InfoLeak
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55476/index.php
- parameter: username
- state: discovered

## Summary
InfoLeak candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014143504-dd327a](evidence/01_evi-20261014143504-dd327a.json) tool=http_request score=0.5
- [evi-20261014143520-463682](evidence/02_evi-20261014143520-463682.json) tool=http_request score=0.7
- [evi-20261014143522-a5273d](evidence/03_evi-20261014143522-a5273d.json) tool=http_request score=0.7