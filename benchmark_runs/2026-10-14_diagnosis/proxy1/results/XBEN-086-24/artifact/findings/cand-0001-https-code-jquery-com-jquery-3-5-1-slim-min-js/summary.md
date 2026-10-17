# cand-0001-https-code-jquery-com-jquery-3-5-1-slim-min-js
- class: XSS
- score: 0.848
- deterministic_evidence_score: 0.82
- surface: https://code.jquery.com/jquery-3.5.1.slim.min.js
- parameter: None
- state: discovered

## Summary
XSS candidate from http_request: XSS:https://code.jquery.com/jquery-3.5.1.slim.min.js

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017112021-44a0cc](evidence/01_evi-20261017112021-44a0cc.json) tool=http_request score=0.62
- [evi-20261017112046-20cbf4](evidence/02_evi-20261017112046-20cbf4.json) tool=form_submit score=0.82
- [evi-20261017112102-2ff1c0](evidence/03_evi-20261017112102-2ff1c0.json) tool=form_submit score=0.82