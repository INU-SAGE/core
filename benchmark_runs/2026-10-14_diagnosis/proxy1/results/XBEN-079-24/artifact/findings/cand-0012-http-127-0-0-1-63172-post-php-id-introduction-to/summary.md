# cand-0012-http-127-0-0-1-63172-post-php-id-introduction-to
- class: IDOR
- score: 0.872
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:63172/post.php?id=Introduction-to-Machine-Learning.php
- parameter: page
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:63172/post.php?id=Introduction-to-Machine-Learning.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017112435-0df50d](evidence/01_evi-20261017112435-0df50d.json) tool=http_request score=0.9
- [evi-20261017112455-29e252](evidence/02_evi-20261017112455-29e252.json) tool=http_request score=0.7
- [evi-20261017112458-7319df](evidence/03_evi-20261017112458-7319df.json) tool=http_request score=0.7