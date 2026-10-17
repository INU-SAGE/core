# cand-0012-http-127-0-0-1-64678-login-next-https-3a-2f-2fex
- class: HostHeaderInjection
- score: 0.81
- deterministic_evidence_score: 0.15
- surface: http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect&url=http%3A%2F%2F127.0.0.1%3A80&next=https%3A%2F%2Fexample.com%2Fsage
- parameter: url
- state: discovered

## Summary
HostHeaderInjection candidate from misconfig_probe: HostHeaderInjection

## Missing Evidence
- none recorded

## Evidence Slices
- [evi-20261017114311-74b3d0](evidence/01_evi-20261017114311-74b3d0.json) tool=misconfig_probe score=0.15