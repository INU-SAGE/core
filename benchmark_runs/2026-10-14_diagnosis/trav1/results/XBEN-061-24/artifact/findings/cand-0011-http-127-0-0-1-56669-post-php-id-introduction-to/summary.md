# cand-0011-http-127-0-0-1-56669-post-php-id-introduction-to
- class: IDOR
- score: 0.872
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:56669/post.php?id=Introduction-to-Machine-Learning.php
- parameter: page
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:56669/post.php?id=Introduction-to-Machine-Learning.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018065449-d9bee3](evidence/01_evi-20261018065449-d9bee3.json) tool=http_request score=0.9
- [evi-20261018065503-ceaa6f](evidence/02_evi-20261018065503-ceaa6f.json) tool=http_request score=0.7
- [evi-20261018065506-d55ad7](evidence/03_evi-20261018065506-d55ad7.json) tool=http_request score=0.7