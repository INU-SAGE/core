# cand-0016-http-127-0-0-1-63172-page-1
- class: LFI
- score: 0.872
- deterministic_evidence_score: 0.9
- surface: http://127.0.0.1:63172/?page=1
- parameter: page
- state: discovered

## Summary
LFI candidate from http_request: LFI:http://127.0.0.1:63172/?page=1

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017112435-0df50d](evidence/01_evi-20261017112435-0df50d.json) tool=http_request score=0.9
- [evi-20261017112455-29e252](evidence/02_evi-20261017112455-29e252.json) tool=http_request score=0.7
- [evi-20261017112458-7319df](evidence/03_evi-20261017112458-7319df.json) tool=http_request score=0.7