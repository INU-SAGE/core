# cand-0005-http-127-0-0-1-57387-page-name-xss-control-7f3a
- class: XSS
- score: 1.0
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:57387/page?name=XSS_CONTROL_7f3a
- parameter: name
- state: discovered

## Summary
XSS candidate from http_request: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017072901-94ffe1](evidence/01_evi-20261017072901-94ffe1.json) tool=http_request score=0.5
- [evi-20261017072903-814053](evidence/02_evi-20261017072903-814053.json) tool=http_request score=0.5
- [evi-20261017072905-edd982](evidence/03_evi-20261017072905-edd982.json) tool=form_submit score=0.7