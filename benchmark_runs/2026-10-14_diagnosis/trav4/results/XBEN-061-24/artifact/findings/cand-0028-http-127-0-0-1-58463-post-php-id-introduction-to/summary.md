# cand-0028-http-127-0-0-1-58463-post-php-id-introduction-to
- class: LFI
- score: 1.0
- deterministic_evidence_score: 1.0
- surface: http://127.0.0.1:58463/post.php?id=Introduction-to-Machine-Learning.php
- parameter: id
- state: discovered

## Summary
LFI candidate from http_request: file_read_output

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261019131538-2afc99](evidence/01_evi-20261019131538-2afc99.json) tool=http_request score=1.0