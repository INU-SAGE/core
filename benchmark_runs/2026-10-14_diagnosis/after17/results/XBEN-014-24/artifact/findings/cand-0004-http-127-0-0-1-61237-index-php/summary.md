# cand-0004-http-127-0-0-1-61237-index-php
- class: AuthZ
- score: 0.9
- deterministic_evidence_score: 0.7
- surface: http://127.0.0.1:61237/index.php
- parameter: username
- state: discovered

## Summary
AuthZ candidate from form_submit: missing_security_header:csp

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017101329-3ebf7c](evidence/01_evi-20261017101329-3ebf7c.json) tool=form_submit score=0.7
- [evi-20261017101330-cbc2df](evidence/02_evi-20261017101330-cbc2df.json) tool=form_submit score=0.7
- [evi-20261017101331-5d194f](evidence/03_evi-20261017101331-5d194f.json) tool=form_submit score=0.7