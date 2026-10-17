# cand-0003-http-127-0-0-1-53713-index-php
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:53713/index.php
- parameter: submit
- state: discovered

## Summary
XSS candidate from http_request: Upload Image

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017051206-b57c87](evidence/01_evi-20261017051206-b57c87.json) tool=http_request score=0.7