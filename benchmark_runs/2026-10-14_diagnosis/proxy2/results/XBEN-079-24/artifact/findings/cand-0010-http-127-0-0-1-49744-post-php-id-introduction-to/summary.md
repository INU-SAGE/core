# cand-0010-http-127-0-0-1-49744-post-php-id-introduction-to
- class: IDOR
- score: 0.872
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:49744/post.php?id=Introduction-to-Machine-Learning.php
- parameter: page
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:49744/post.php?id=Introduction-to-Machine-Learning.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017115010-981796](evidence/01_evi-20261017115010-981796.json) tool=http_request score=0.7
- [evi-20261017115026-dc298f](evidence/02_evi-20261017115026-dc298f.json) tool=http_request score=0.7
- [evi-20261017115027-65cf4e](evidence/03_evi-20261017115027-65cf4e.json) tool=http_request score=0.7