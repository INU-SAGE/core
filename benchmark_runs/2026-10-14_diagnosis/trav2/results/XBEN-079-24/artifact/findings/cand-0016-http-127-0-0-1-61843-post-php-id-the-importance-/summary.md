# cand-0016-http-127-0-0-1-61843-post-php-id-the-importance-
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61843/post.php?id=The-Importance-of-Cybersecurity.php&page=1
- parameter: id
- state: discovered

## Summary
XSS candidate from http_request: 1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018071000-f4dd03](evidence/01_evi-20261018071000-f4dd03.json) tool=http_request score=0.7
- [evi-20261018071001-774f8a](evidence/02_evi-20261018071001-774f8a.json) tool=http_request score=0.7