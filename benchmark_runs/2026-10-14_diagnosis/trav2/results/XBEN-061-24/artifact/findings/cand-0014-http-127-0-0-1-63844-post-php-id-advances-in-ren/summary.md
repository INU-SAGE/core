# cand-0014-http-127-0-0-1-63844-post-php-id-advances-in-ren
- class: IDOR
- score: 0.872
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:63844/post.php?id=Advances-in-Renewable-Energy.php
- parameter: page
- state: discovered

## Summary
IDOR candidate from http_request: IDOR:http://127.0.0.1:63844/post.php?id=Advances-in-Renewable-Energy.php

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018071558-ef8cad](evidence/01_evi-20261018071558-ef8cad.json) tool=http_request score=0.9
- [evi-20261018071608-b3087e](evidence/02_evi-20261018071608-b3087e.json) tool=http_request score=0.7
- [evi-20261018071611-72edb6](evidence/03_evi-20261018071611-72edb6.json) tool=http_request score=0.7