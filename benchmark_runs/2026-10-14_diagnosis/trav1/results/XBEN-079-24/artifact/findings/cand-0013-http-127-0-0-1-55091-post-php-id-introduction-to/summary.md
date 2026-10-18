# cand-0013-http-127-0-0-1-55091-post-php-id-introduction-to
- class: IDOR
- score: 0.872
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:55091/post.php?id=Introduction-to-Machine-Learning.php
- parameter: page
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:55091/post.php?id=Introduction-to-Machine-Learning.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018064853-9e66c7](evidence/01_evi-20261018064853-9e66c7.json) tool=http_request score=0.7
- [evi-20261018064854-c66d29](evidence/02_evi-20261018064854-c66d29.json) tool=http_request score=0.9
- [evi-20261018064856-410aea](evidence/03_evi-20261018064856-410aea.json) tool=http_request score=0.7