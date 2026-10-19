# cand-0005-http-127-0-0-1-61320-post-php-id-the-importance-
- class: IDOR
- score: 0.726
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61320/post.php?id=The-Importance-of-Cybersecurity.php
- parameter: None
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:61320/post.php?id=The-Importance-of-Cybersecurity.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018132156-7cd6fb](evidence/01_evi-20261018132156-7cd6fb.json) tool=http_request score=0.7