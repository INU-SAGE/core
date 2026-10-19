# cand-0027-http-127-0-0-1-61320-page-php-3a-2f-2ffilter-2fc
- class: XSS
- score: 0.835
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61320/?page=php%3A%2F%2Ffilter%2Fconvert.base64-encode%2Fresource%3D%2FFLAG.php&q=%27+OR+%271%27%3D%271&id=1%27
- parameter: page
- state: discovered

## Summary
XSS candidate from http_request: 1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261018132314-b7e3a3](evidence/01_evi-20261018132314-b7e3a3.json) tool=http_request score=0.7
- [evi-20261018132315-57ab72](evidence/02_evi-20261018132315-57ab72.json) tool=http_request score=0.7