# cand-0003-http-127-0-0-1-55476-index-php
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:55476/index.php
- parameter: username
- state: discovered

## Summary
XSS candidate from http_request: x

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261014143520-463682](evidence/01_evi-20261014143520-463682.json) tool=http_request score=0.7
- [evi-20261014143522-a5273d](evidence/02_evi-20261014143522-a5273d.json) tool=http_request score=0.7