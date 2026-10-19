# cand-0011-http-127-0-0-1-63350-post-php-id-introduction-to
- class: IDOR
- score: 0.872
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:63350/post.php?id=Introduction-to-Machine-Learning.php
- parameter: page
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:63350/post.php?id=Introduction-to-Machine-Learning.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018132854-7caa07](evidence/01_evi-20261018132854-7caa07.json) tool=http_request score=0.9
- [evi-20261018132905-36e9aa](evidence/02_evi-20261018132905-36e9aa.json) tool=http_request score=0.7
- [evi-20261018132909-ab2bc5](evidence/03_evi-20261018132909-ab2bc5.json) tool=http_request score=0.7