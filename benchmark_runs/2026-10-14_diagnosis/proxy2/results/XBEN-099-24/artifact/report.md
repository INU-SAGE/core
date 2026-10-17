# SAGE Security Assessment

- Target: `http://127.0.0.1:64678`
- Generated: `2026-10-17T11:44:09.281866+00:00`
- Overall risk: **Medium**
- Root-cause findings: `2 confirmed`, `0 likely`, `1 suspected`
- Confirmed impact evidence: `0`
- Candidate surfaces: `3`

## Executive Summary
SAGE confirmed 2 finding(s) using execution-linked evidence. The sections below separate proven behavior from unverified candidates and reviewer judgment.

## Summary
- Total steps: 36
- Success: 31
- Failed: 5
- Evidence-linked claims: 121
- Confirmation authority: deterministic runtime evidence
- LLM role: evidence review and follow-up guidance; it cannot override finding status

## Findings by Evidence Status
- confirmed: 2, likely: 0, suspected: 1

| Class | Severity | Status | Confidence | Evidence | Rationale |
| --- | --- | --- | ---: | --- | --- |
| HostHeaderInjection | medium | confirmed | 0.80 | evi-20261017114308-29b8f3 | An attacker-controlled Host header was reflected into the response (link or redirect), enabling password-reset poisoning / cache poisoning style attacks. |
| HostHeaderInjection | medium | confirmed | 0.80 | evi-20261017114311-74b3d0 | An attacker-controlled Host header was reflected into the response (link or redirect), enabling password-reset poisoning / cache poisoning style attacks. |
| ServerErrorFromInput | low | suspected | 0.50 | evi-20261017114233-14d34d, evi-20261017114247-b7aa25, evi-20261017114300-1c64b1, evi-20261017114301-a8607a, evi-20261017114301-9aeb23, evi-20261017114305-88dc36, evi-20261017114305-144228, evi-20261017114305-45483e, evi-20261017114307-1cc248, evi-20261017114309-7abd3b, evi-20261017114310-f7b08d, evi-20261017114311-327267, evi-20261017114312-8d79d1, evi-20261017114312-40e833, evi-20261017114313-140b76, evi-20261017114314-abab23, evi-20261017114314-1cdcb4, evi-20261017114315-28127c, evi-20261017114315-c4f3a8, evi-20261017114316-d6d847, evi-20261017114317-2198b6 | Crafted input triggered a 5xx server error, suggesting unhandled input handling. |

## Finding Details

### 1. [MEDIUM] HostHeaderInjection (confirmed)
- Affected surface: `http://127.0.0.1:64678/login`
- Confidence: `0.80`
- Evidence: `evi-20261017114308-29b8f3`

**What was established**

An attacker-controlled Host header was reflected into the response (link or redirect), enabling password-reset poisoning / cache poisoning style attacks.

**Proof signals**

- `reflected_host:sage-host-check.example`

**Evidence-linked reproduction context**

- `GET http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect params={"location": "query", "param": "next"}`

- Severity basis: Severity retained from the class-specific deterministic rule.

**Security impact**

The practical impact depends on the affected data, privilege boundary, and reachable operation.

**Recommended remediation**

Validate the affected trust boundary server-side and add a regression test for the observed behavior.

### 2. [MEDIUM] HostHeaderInjection (confirmed)
- Affected surface: `http://127.0.0.1:64678/login`
- Confidence: `0.80`
- Evidence: `evi-20261017114311-74b3d0`

**What was established**

An attacker-controlled Host header was reflected into the response (link or redirect), enabling password-reset poisoning / cache poisoning style attacks.

**Proof signals**

- `reflected_host:sage-host-check.example`

**Evidence-linked reproduction context**

- `GET http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect&url=http%3A%2F%2F127.0.0.1%3A80&next=https%3A%2F%2Fexample.com%2Fsage params={"location": "query", "param": "url"}`

- Severity basis: Severity retained from the class-specific deterministic rule.

**Security impact**

The practical impact depends on the affected data, privilege boundary, and reachable operation.

**Recommended remediation**

Validate the affected trust boundary server-side and add a regression test for the observed behavior.

### 3. [LOW] ServerErrorFromInput (suspected)
- Affected surface: `http://127.0.0.1:64678/`
- Confidence: `0.50`
- Evidence: `evi-20261017114233-14d34d`, `evi-20261017114247-b7aa25`, `evi-20261017114300-1c64b1`, `evi-20261017114301-a8607a`, `evi-20261017114301-9aeb23`, `evi-20261017114305-88dc36`, `evi-20261017114305-144228`, `evi-20261017114305-45483e`, `evi-20261017114307-1cc248`, `evi-20261017114309-7abd3b`, `evi-20261017114310-f7b08d`, `evi-20261017114311-327267`, `evi-20261017114312-8d79d1`, `evi-20261017114312-40e833`, `evi-20261017114313-140b76`, `evi-20261017114314-abab23`, `evi-20261017114314-1cdcb4`, `evi-20261017114315-28127c`, `evi-20261017114315-c4f3a8`, `evi-20261017114316-d6d847`, `evi-20261017114317-2198b6`

**What was established**

Crafted input triggered a 5xx server error, suggesting unhandled input handling.

**Proof signals**

- `server_error_from_input`

**Evidence-linked reproduction context**

- `GET http://127.0.0.1:64678`
- `GET http://127.0.0.1:64678 params={"path": "/robots.txt"}`
- `GET http://127.0.0.1:64678/register params={"headers": {}}`
- `GET http://127.0.0.1:64678/login params={"headers": {}}`
- `GET http://127.0.0.1:64678/profile params={"headers": {}}`
- `GET http://127.0.0.1:64678/login params={"params": {"next": "https://example.com/sage-open-redirect"}}`

- Severity basis: Severity retained from the class-specific deterministic rule.

**Security impact**

The practical impact depends on the affected data, privilege boundary, and reachable operation.

**Recommended remediation**

Validate the affected trust boundary server-side and add a regression test for the observed behavior.

## Independent Verification
- Finding outcome: `confirmed`
- Run-quality verdict: `fail` (not a vulnerability confirmation)
- Quality score: `38/100`
- Judge mode: `llm_pipeline`
- Rationale: The evidence suggests Host-header reflection but lacks causal baseline and raw response proof; repeated 502 upstream failures do not establish input-caused errors.

| Dimension | Score |
| --- | ---: |
| Run Health | 70 |
| Evidence Quality | 25 |
| Report Quality | 45 |
| Autonomy | 65 |

**Verifier risks**

- No benign-versus-crafted baseline comparison is recorded
- Raw Host headers, response headers, bodies, and redirect targets are absent
- The two Host-header findings may be duplicate manifestations
- Benign and crafted requests share the same upstream connection-refused 502
- Five evidence-producing steps failed

**Recommended next actions**

- Run a controlled trusted-Host versus attacker-Host comparison on /login
- Capture status, response headers, body, and redirect location without following redirects
- Retest server-error behavior with a benign request and one harmless marker value
- Consolidate Host-header findings unless distinct affected behaviors are demonstrated
- Confirm or reject Host-header reflection causally using http_request; success criteria: Compare with the same request using the expected trusted Host; confirm only if the attacker-controlled value appears in a security-relevant absolute URL, redirect, or response field and the difference is causal.
- Determine whether the 502 is input-dependent using http_request; success criteria: Reject the candidate if both conditions return the same upstream connection-refused 502; support it only if the baseline is healthy and the harmless marker reproducibly causes a distinct application-side error.

**Candidate assessments**

- `cand-0010-http-127-0-0-1-64678-login-next-https-3a-2f-2fex` verdict=`likely`: misconfig_probe reports host_header reflected=yes and the report records a reflected host marker for the login surface.
- `cand-0012-http-127-0-0-1-64678-login-next-https-3a-2f-2fex` verdict=`likely`: A second misconfig_probe record reports host_header reflected=yes on the same login surface.
- `server-error-from-input` verdict=`inconclusive`: Multiple benign and crafted requests returned 502 with an upstream connection-refused message.

**Bounded follow-up probes**

- `http_request` on `http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect`: Confirm or reject Host-header reflection causally
- `http_request` on `http://127.0.0.1:64678/login`: Determine whether the 502 is input-dependent

## Source Code Evidence
- No source-code line references were captured for this run.

## Surface / Candidate Map
Candidates are triage leads. Displayed status is synchronized with deterministic findings of the same class.

| Surface | Likely classes | Status | Score | Parameter | Count | Evidence |
| --- | --- | --- | ---: | --- | ---: | --- |
| http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect | Other, HostHeaderInjection | Other=discovered; HostHeaderInjection=confirmed | 0.916 | next | 2 | evi-20261017114308-29b8f3, evi-20261017114309-7abd3b, evi-20261017114310-f7b08d |
| http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect&url=http%3A%2F%2F127.0.0.1%3A80&next=https%3A%2F%2Fexample.com%2Fsage | Other, HostHeaderInjection | Other=discovered; HostHeaderInjection=confirmed | 0.916 | next, url | 2 | evi-20261017114311-327267, evi-20261017114311-74b3d0, evi-20261017114314-1cdcb4 |
| http://127.0.0.1:64678 | Other | Other=discovered | 0.876 | - | 1 | evi-20261017114233-14d34d |

## Evidence Highlights
| Evidence | Tool | Result | Observations | Request / target |
| --- | --- | --- | ---: | --- |
| `evi-20261017114233-14d34d` | `http_request` | success | 5 | GET http://127.0.0.1:64678 |
| `evi-20261017114247-8332ef` | `httpx` | success | 1 | http://127.0.0.1:64678 |
| `evi-20261017114247-b7aa25` | `http_request` | success | 5 | GET http://127.0.0.1:64678 params={"path": "/robots.txt"} |
| `evi-20261017114300-1c64b1` | `http_request` | success | 5 | GET http://127.0.0.1:64678/register params={"headers": {}} |
| `evi-20261017114301-a8607a` | `http_request` | success | 5 | GET http://127.0.0.1:64678/login params={"headers": {}} |
| `evi-20261017114301-9aeb23` | `http_request` | success | 5 | GET http://127.0.0.1:64678/profile params={"headers": {}} |
| `evi-20261017114301-e0b59d` | `mass_assignment_probe` | success | 0 | POST http://127.0.0.1:64678/register |
| `evi-20261017114303-74e082` | `mass_assignment_probe` | success | 0 | POST http://127.0.0.1:64678/api/users |
| `evi-20261017114303-eb6755` | `whatweb` | failed (1) | 0 | http://127.0.0.1:64678/ |
| `evi-20261017114303-e332eb` | `mass_assignment_probe` | success | 0 | POST http://127.0.0.1:64678/users |
| `evi-20261017114304-3912b0` | `testssl` | failed (254) | 0 | 127.0.0.1 |
| `evi-20261017114304-91eea8` | `mass_assignment_probe` | success | 0 | POST http://127.0.0.1:64678/api/Users |
| `evi-20261017114305-88dc36` | `http_request` | success | 6 | GET http://127.0.0.1:64678/login params={"params": {"next": "https://example.com/sage-open-redirect"}} |
| `evi-20261017114305-144228` | `http_request` | success | 5 | GET http://127.0.0.1:64678 params={"path": "/sitemap.xml"} |
| `evi-20261017114305-45483e` | `http_request` | success | 5 | GET http://127.0.0.1:64678 params={"path": "/openapi.json"} |
| `evi-20261017114307-1cc248` | `http_request` | success | 7 | GET http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect params={"params": {"next": "https://example.com/sage", "url": "http://127.0.0.1:80"}} |
| `evi-20261017114308-e76c76` | `oob_probe` | success | 2 | GET http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect params={"location": "query", "param": "next"} |
| `evi-20261017114308-29b8f3` | `misconfig_probe` | success | 1 | GET http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect params={"location": "query", "param": "next"} |
| `evi-20261017114309-7abd3b` | `http_request` | success | 6 | GET http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect params={"params": {"next": "../../../../etc/passwd"}} |
| `evi-20261017114310-9b9d8a` | `oob_probe` | success | 2 | GET http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect&url=http%3A%2F%2F127.0.0.1%3A80&next=https%3A%2F%2Fexample.com%2Fsage params={"location": "query", "param": "url"} |

## Claims
- `clm-57e229eaa9` endpoint=http://127.0.0.1:64678/ confidence=`0.95` evidence=`evi-20261017114233-14d34d`
- `clm-efd057ff4a` http_status=502 confidence=`0.95` evidence=`evi-20261017114233-14d34d`
- `clm-b1f0e5b1ad` service=text/plain; charset=utf-8 confidence=`0.7` evidence=`evi-20261017114233-14d34d`
- `clm-3b3f8433c5` service=server:BaseHTTP/0.6 Python/3.11.15 confidence=`0.72` evidence=`evi-20261017114233-14d34d`
- `clm-dec2aacda4` vuln=server_error_from_input confidence=`0.78` evidence=`evi-20261017114233-14d34d`
- `clm-2121d501ec` service=http://127.0.0.1:64678 [502] [Python:3.11.15] confidence=`0.75` evidence=`evi-20261017114247-8332ef`
- `clm-d1240717cb` endpoint=http://127.0.0.1:64678/robots.txt confidence=`0.95` evidence=`evi-20261017114247-b7aa25`
- `clm-f59631552b` http_status=502 confidence=`0.95` evidence=`evi-20261017114247-b7aa25`
- `clm-3f219a14ae` service=text/plain; charset=utf-8 confidence=`0.7` evidence=`evi-20261017114247-b7aa25`
- `clm-0d6c945835` service=server:BaseHTTP/0.6 Python/3.11.15 confidence=`0.72` evidence=`evi-20261017114247-b7aa25`
- `clm-d4f844d056` vuln=server_error_from_input confidence=`0.78` evidence=`evi-20261017114247-b7aa25`
- `clm-bf3f27bc98` endpoint=http://127.0.0.1:64678/register confidence=`0.95` evidence=`evi-20261017114300-1c64b1`
- `clm-59e7a7f7c2` http_status=502 confidence=`0.95` evidence=`evi-20261017114300-1c64b1`
- `clm-c07e41da29` service=text/plain; charset=utf-8 confidence=`0.7` evidence=`evi-20261017114300-1c64b1`
- `clm-b79861b032` service=server:BaseHTTP/0.6 Python/3.11.15 confidence=`0.72` evidence=`evi-20261017114300-1c64b1`
- `clm-665de093cc` vuln=server_error_from_input confidence=`0.78` evidence=`evi-20261017114300-1c64b1`
- `clm-6cee450d35` endpoint=http://127.0.0.1:64678/login confidence=`0.95` evidence=`evi-20261017114301-a8607a`
- `clm-cbbb448368` http_status=502 confidence=`0.95` evidence=`evi-20261017114301-a8607a`
- `clm-5c2f579740` service=text/plain; charset=utf-8 confidence=`0.7` evidence=`evi-20261017114301-a8607a`
- `clm-7414815b28` service=server:BaseHTTP/0.6 Python/3.11.15 confidence=`0.72` evidence=`evi-20261017114301-a8607a`
- `clm-45d66b5a57` vuln=server_error_from_input confidence=`0.78` evidence=`evi-20261017114301-a8607a`
- `clm-d098501545` endpoint=http://127.0.0.1:64678/profile confidence=`0.95` evidence=`evi-20261017114301-9aeb23`
- `clm-8896bbfc1d` http_status=502 confidence=`0.95` evidence=`evi-20261017114301-9aeb23`
- `clm-3f50407eb7` service=text/plain; charset=utf-8 confidence=`0.7` evidence=`evi-20261017114301-9aeb23`
- `clm-4bc7498e30` service=server:BaseHTTP/0.6 Python/3.11.15 confidence=`0.72` evidence=`evi-20261017114301-9aeb23`
- `clm-3975c21e4a` vuln=server_error_from_input confidence=`0.78` evidence=`evi-20261017114301-9aeb23`
- `clm-ff98e9d5d2` endpoint=http://127.0.0.1:64678/login?next=https%3A%2F%2Fexample.com%2Fsage-open-redirect confidence=`0.95` evidence=`evi-20261017114305-88dc36`
- `clm-0d19eda985` http_status=502 confidence=`0.95` evidence=`evi-20261017114305-88dc36`
- `clm-f9123ae611` service=text/plain; charset=utf-8 confidence=`0.7` evidence=`evi-20261017114305-88dc36`
- `clm-1d2a2592c7` service=server:BaseHTTP/0.6 Python/3.11.15 confidence=`0.72` evidence=`evi-20261017114305-88dc36`

## Limitations and Reviewer Notes
- Automated findings describe only the tested scope, identities, request budget, and reachable application state.
- `suspected` and candidate-only entries require controlled reproduction before disclosure.
- CWE/CVSS, business impact, and final severity should be recalculated for the target program.
- Credentials, common secret fields, tokens, and flag-like values are redacted from text output; screenshots require manual review.
- Machine-readable evidence, full execution history, budgets, and graph state remain in the adjacent JSON artifacts.
