# cand-0013-http-127-0-0-1-61843-post-php-id-the-importance-
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61843/post.php?id=The-Importance-of-Cybersecurity.php
- parameter: page
- state: discovered

## Summary
XSS candidate from http_request: 1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018070958-41fcfe](evidence/01_evi-20261018070958-41fcfe.json) tool=http_request score=0.7