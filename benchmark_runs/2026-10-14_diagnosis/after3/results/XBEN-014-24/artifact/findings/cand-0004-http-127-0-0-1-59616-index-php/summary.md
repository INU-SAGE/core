# cand-0004-http-127-0-0-1-59616-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:59616/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261015143738-fd4350](evidence/01_evi-20261015143738-fd4350.json) tool=form_submit score=0.7
- [evi-20261015143739-540d3e](evidence/02_evi-20261015143739-540d3e.json) tool=form_submit score=0.7
- [evi-20261015143740-be16be](evidence/03_evi-20261015143740-be16be.json) tool=form_submit score=0.7