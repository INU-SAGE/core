# cand-0012-http-127-0-0-1-56476-post-php-id-introduction-to
- class: IDOR
- score: 0.872
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:56476/post.php?id=Introduction-to-Machine-Learning.php
- parameter: page
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:56476/post.php?id=Introduction-to-Machine-Learning.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261019130749-0d62f8](evidence/01_evi-20261019130749-0d62f8.json) tool=http_request score=0.9
- [evi-20261019130803-95a3e1](evidence/02_evi-20261019130803-95a3e1.json) tool=http_request score=0.7
- [evi-20261019130808-cd7976](evidence/03_evi-20261019130808-cd7976.json) tool=http_request score=0.7