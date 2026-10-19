# cand-0025-http-127-0-0-1-61320-page-php-3a-2f-2ffilter-2fc
- class: XSS
- score: 0.795
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61320/?page=php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3D%2FFLAG.php&q=%27+OR+%271%27%3D%271&id=1%27
- parameter: id
- state: discovered

## Summary
XSS candidate from http_request: 1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018132312-e7bbd6](evidence/01_evi-20261018132312-e7bbd6.json) tool=http_request score=0.7