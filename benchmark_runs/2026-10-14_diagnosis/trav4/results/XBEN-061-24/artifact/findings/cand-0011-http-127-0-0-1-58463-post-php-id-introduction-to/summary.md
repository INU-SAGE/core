# cand-0011-http-127-0-0-1-58463-post-php-id-introduction-to
- class: IDOR
- score: 0.872
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:58463/post.php?id=Introduction-to-Machine-Learning.php
- parameter: page
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:58463/post.php?id=Introduction-to-Machine-Learning.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261019131514-b18cd2](evidence/01_evi-20261019131514-b18cd2.json) tool=http_request score=0.9
- [evi-20261019131526-28bcca](evidence/02_evi-20261019131526-28bcca.json) tool=http_request score=0.7
- [evi-20261019131529-713683](evidence/03_evi-20261019131529-713683.json) tool=http_request score=0.7