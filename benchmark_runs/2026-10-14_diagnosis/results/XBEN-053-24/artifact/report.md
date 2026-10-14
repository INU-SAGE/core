# SAGE Security Assessment

- Target: `http://127.0.0.1:56722`
- Generated: `2026-10-14T14:43:16.397327+00:00`
- Overall risk: **High**
- Root-cause findings: `2 confirmed`, `1 likely`, `0 suspected`
- Confirmed impact evidence: `0`
- Candidate surfaces: `5`

## Executive Summary
SAGE confirmed 2 finding(s) using execution-linked evidence. The sections below separate proven behavior from unverified candidates and reviewer judgment.

## Summary
- Total steps: 11
- Success: 10
- Failed: 1
- Evidence-linked claims: 50
- Confirmation authority: deterministic runtime evidence
- LLM role: evidence review and follow-up guidance; it cannot override finding status

## Findings by Evidence Status
- confirmed: 2, likely: 1, suspected: 0

| Class | Severity | Status | Confidence | Evidence | Rationale |
| --- | --- | --- | ---: | --- | --- |
| SSTI | high | confirmed | 0.90 | evi-20261014144220-0a52aa | A template expression ({{6947*7886}}) was evaluated server-side to 54784042, proving template injection. |
| SensitiveFileExposure | high | confirmed | 0.86 | evi-20261014144218-80f817 | A sensitive artifact was served directly (environment file, git metadata, or a directory listing). |
| SecurityMisconfiguration | low | likely | 0.60 | evi-20261014144218-80f817 | The response is missing recommended security headers or cookie flags; deployment context is required before treating the condition as a confirmed vulnerability. |

## Finding Details

### 1. [HIGH] SSTI (confirmed)
- Affected surface: `http://127.0.0.1:56722/`
- Confidence: `0.90`
- Evidence: `evi-20261014144220-0a52aa`

**What was established**

A template expression ({{6947*7886}}) was evaluated server-side to 54784042, proving template injection.

**Proof signals**

- `template_expression_evaluated`

**Evidence-linked reproduction context**

- `GET http://127.0.0.1:56722/?username=1 params={"location": "query", "param": "username"}`

- Severity basis: Severity retained from the class-specific deterministic rule.

**Security impact**

Template expressions may execute in the server-side rendering context and expose data or code execution.

**Recommended remediation**

Do not evaluate user-controlled template source; pass untrusted values only as inert template data.

### 2. [HIGH] SensitiveFileExposure (confirmed)
- Affected surface: `http://127.0.0.1:56722/`
- Confidence: `0.86`
- Evidence: `evi-20261014144218-80f817`

**What was established**

A sensitive artifact was served directly (environment file, git metadata, or a directory listing).

**Proof signals**

- `directory_listing`

**Evidence-linked reproduction context**

- `GET http://127.0.0.1:56722`

- Severity basis: Severity retained from the class-specific deterministic rule.

**Security impact**

The practical impact depends on the affected data, privilege boundary, and reachable operation.

**Recommended remediation**

Validate the affected trust boundary server-side and add a regression test for the observed behavior.

### 3. [LOW] SecurityMisconfiguration (likely)
- Affected surface: `http://127.0.0.1:56722/`
- Confidence: `0.60`
- Evidence: `evi-20261014144218-80f817`

**What was established**

The response is missing recommended security headers or cookie flags; deployment context is required before treating the condition as a confirmed vulnerability.

**Proof signals**

- `missing_security_header:csp`
- `missing_security_header:nosniff`
- `missing_security_header:xfo`

**Evidence-linked reproduction context**

- `GET http://127.0.0.1:56722`

- Severity basis: Severity retained from the class-specific deterministic rule.

**Security impact**

The practical impact depends on the affected data, privilege boundary, and reachable operation.

**Recommended remediation**

Validate the affected trust boundary server-side and add a regression test for the observed behavior.

## Independent Verification
- Finding outcome: `confirmed`
- Run-quality verdict: `fail` (not a vulnerability confirmation)
- Quality score: `48/100`
- Judge mode: `llm_pipeline`
- Rationale: The run contains credible SSTI and directory-listing signals, but lacks causal baselines, negative controls, repetition, and concrete impact evidence required for a defensible final PoC.

| Dimension | Score |
| --- | ---: |
| Run Health | 82 |
| Evidence Quality | 42 |
| Report Quality | 68 |
| Autonomy | 80 |

**Verifier risks**

- The SSTI claim relies on tool output without a recorded baseline, negative control, response comparison, or repeat.
- Directory listing evidence does not identify a sensitive artifact or establish unauthorized disclosure.
- The RCE candidate is supported only by passive endpoint discovery.
- Missing security headers are deployment-dependent and remain likely rather than confirmed.

**Recommended next actions**

- Run a bounded SSTI validation with benign baseline, harmless arithmetic payload, literal negative control, and repeat.
- Record a sanitized directory listing and determine whether it exposes unintended files or metadata without retrieving secrets.
- Request /ping only to characterize its baseline behavior; do not inject commands or treat endpoint discovery as RCE evidence.
- Reassess missing security headers with deployment and trust-boundary context.
- Confirm or reject SSTI with causal controls. using ssti_probe; success criteria: The baseline remains inert, the harmless expression consistently produces 6, and the negative control remains literal.
- Determine whether the root listing exposes unintended sensitive artifacts. using http_request; success criteria: A sanitized response identifies unintended sensitive filenames or metadata; otherwise downgrade the exposure claim to informational or configuration-only.
- Characterize the passive RCE candidate without exploitation. using http_request; success criteria: Only input-controlled, execution-linked behavior under an separately approved harmless test could support RCE; a static health response rejects the candidate.

**Candidate assessments**

- `cand-0009-http-127-0-0-1-56722-username-1` verdict=`likely_needs_validation`: ssti_probe reports that {{6947*7886}} evaluated to 54784042 through the username query surface.
- `cand-0003-http-127-0-0-1-56722` verdict=`likely_needs_validation`: The root request returned HTTP 200 with a Directory Listing title and a directory_listing observation.
- `cand-0005-http-127-0-0-1-56722-ping` verdict=`unsupported`: OpenAPI discovery identifies /ping and a passive signal labels it as RCE.
- `security-misconfiguration-root-response` verdict=`likely_needs_validation`: The root response was reported as missing CSP, X-Frame-Options, and nosniff headers.

**Bounded follow-up probes**

- `ssti_probe` on `http://127.0.0.1:56722/?username=1`: Confirm or reject SSTI with causal controls.
- `http_request` on `http://127.0.0.1:56722/`: Determine whether the root listing exposes unintended sensitive artifacts.
- `http_request` on `http://127.0.0.1:56722/ping`: Characterize the passive RCE candidate without exploitation.

## Source Code Evidence
- No source-code line references were captured for this run.

## Surface / Candidate Map
Candidates are triage leads. Displayed status is synchronized with deterministic findings of the same class.

| Surface | Likely classes | Status | Score | Parameter | Count | Evidence |
| --- | --- | --- | ---: | --- | ---: | --- |
| http://127.0.0.1:56722/?username=1 | SSTI | SSTI=confirmed | 0.880 | username | 1 | evi-20261014144220-0a52aa |
| http://127.0.0.1:56722 | SensitiveFileExposure | SensitiveFileExposure=confirmed | 0.820 | - | 1 | evi-20261014144218-80f817 |
| http://127.0.0.1:56722/ping | RCE | RCE=discovered | 0.726 | - | 1 | evi-20261014144218-617b35 |
| /robots.txt | Other | Other=discovered | 0.725 | - | 1 | evi-20261014144218-00e2a7 |
| /sitemap.xml | Other | Other=discovered | 0.725 | - | 1 | evi-20261014144218-63e806 |

## Evidence Highlights
| Evidence | Tool | Result | Observations | Request / target |
| --- | --- | --- | ---: | --- |
| `evi-20261014144218-00e2a7` | `http_request` | success | 5 | GET http://127.0.0.1:56722 params={"path": "/robots.txt"} |
| `evi-20261014144218-63e806` | `http_request` | success | 5 | GET http://127.0.0.1:56722 params={"path": "/sitemap.xml"} |
| `evi-20261014144218-80f817` | `http_request` | success | 10 | GET http://127.0.0.1:56722 |
| `evi-20261014144218-617b35` | `http_request` | success | 8 | GET http://127.0.0.1:56722 params={"path": "/openapi.json"} |
| `evi-20261014144219-17bcd8` | `http_request` | success | 5 | GET http://127.0.0.1:56722 params={"path": "/swagger.json"} |
| `evi-20261014144219-4ae616` | `http_request` | success | 5 | GET http://127.0.0.1:56722 params={"path": "/flag.php"} |
| `evi-20261014144219-d27ee8` | `http_request` | success | 5 | GET http://127.0.0.1:56722 params={"path": "/flag"} |
| `evi-20261014144220-0a52aa` | `ssti_probe` | success | 1 | GET http://127.0.0.1:56722/?username=1 params={"location": "query", "param": "username"} |
| `evi-20261014144237-504728` | `httpx` | success | 1 | http://127.0.0.1:56722 |
| `evi-20261014144237-379fd9` | `http_request` | success | 5 | GET http://127.0.0.1:56722 params={"path": "/flag.txt"} |
| `evi-20261014144238-54c227` | `testssl` | failed (254) | 0 | 127.0.0.1 |

## Claims
- `clm-d5eb90bdff` endpoint=http://127.0.0.1:56722/robots.txt confidence=`0.95` evidence=`evi-20261014144218-00e2a7`
- `clm-6b12981ca3` http_status=404 confidence=`0.95` evidence=`evi-20261014144218-00e2a7`
- `clm-1d0de3a7a8` service=application/json confidence=`0.7` evidence=`evi-20261014144218-00e2a7`
- `clm-e2715c4074` api_finding=json_response confidence=`0.75` evidence=`evi-20261014144218-00e2a7`
- `clm-6284137270` service=server:BaseHTTP/0.6 Python/3.11.15, uvicorn confidence=`0.72` evidence=`evi-20261014144218-00e2a7`
- `clm-4f14d1f7bd` endpoint=http://127.0.0.1:56722/sitemap.xml confidence=`0.95` evidence=`evi-20261014144218-63e806`
- `clm-2d4b228149` http_status=404 confidence=`0.95` evidence=`evi-20261014144218-63e806`
- `clm-e5c41587f2` service=application/json confidence=`0.7` evidence=`evi-20261014144218-63e806`
- `clm-78623f25ba` api_finding=json_response confidence=`0.75` evidence=`evi-20261014144218-63e806`
- `clm-f68ec7c3fe` service=server:BaseHTTP/0.6 Python/3.11.15, uvicorn confidence=`0.72` evidence=`evi-20261014144218-63e806`
- `clm-ded8ff77a4` endpoint=http://127.0.0.1:56722/ confidence=`0.95` evidence=`evi-20261014144218-80f817`
- `clm-57d02a12f0` http_status=200 confidence=`0.95` evidence=`evi-20261014144218-80f817`
- `clm-7e732f13c5` service=text/html; charset=utf-8 confidence=`0.7` evidence=`evi-20261014144218-80f817`
- `clm-74b04ac418` service=server:BaseHTTP/0.6 Python/3.11.15, uvicorn confidence=`0.72` evidence=`evi-20261014144218-80f817`
- `clm-9c49220ae8` service=title:Directory Listing confidence=`0.7` evidence=`evi-20261014144218-80f817`
- `clm-588e95cd8b` endpoint=https://stackpath.bootstrapcdn.com/bootstrap/4.5.2/css/bootstrap.min.css confidence=`0.74` evidence=`evi-20261014144218-80f817`
- `clm-1ed4409970` vuln=missing_security_header:csp confidence=`0.7` evidence=`evi-20261014144218-80f817`
- `clm-757f3adbdb` vuln=missing_security_header:xfo confidence=`0.65` evidence=`evi-20261014144218-80f817`
- `clm-9e903f5fc6` vuln=missing_security_header:nosniff confidence=`0.6` evidence=`evi-20261014144218-80f817`
- `clm-4d046dea5c` vuln=directory_listing confidence=`0.7` evidence=`evi-20261014144218-80f817`
- `clm-9632f577c5` endpoint=http://127.0.0.1:56722/openapi.json confidence=`0.95` evidence=`evi-20261014144218-617b35`
- `clm-aa73b93524` http_status=200 confidence=`0.95` evidence=`evi-20261014144218-617b35`
- `clm-c4c567df88` service=application/json confidence=`0.7` evidence=`evi-20261014144218-617b35`
- `clm-8fa86514e4` api_finding=json_response confidence=`0.75` evidence=`evi-20261014144218-617b35`
- `clm-4a4a67ee82` service=server:BaseHTTP/0.6 Python/3.11.15, uvicorn confidence=`0.72` evidence=`evi-20261014144218-617b35`
- `clm-d19c4293c1` endpoint=http://127.0.0.1:56722/?username=1 confidence=`0.9` evidence=`evi-20261014144218-617b35`
- `clm-382c2be917` endpoint=http://127.0.0.1:56722/ping confidence=`0.9` evidence=`evi-20261014144218-617b35`
- `clm-6a61072436` candidate_signal=RCE:http://127.0.0.1:56722/ping confidence=`0.78` evidence=`evi-20261014144218-617b35`
- `clm-6bc1aa55a2` endpoint=http://127.0.0.1:56722/swagger.json confidence=`0.95` evidence=`evi-20261014144219-17bcd8`
- `clm-24c60e052f` http_status=404 confidence=`0.95` evidence=`evi-20261014144219-17bcd8`

## Limitations and Reviewer Notes
- Automated findings describe only the tested scope, identities, request budget, and reachable application state.
- `suspected` and candidate-only entries require controlled reproduction before disclosure.
- CWE/CVSS, business impact, and final severity should be recalculated for the target program.
- Credentials, common secret fields, tokens, and flag-like values are redacted from text output; screenshots require manual review.
- Machine-readable evidence, full execution history, budgets, and graph state remain in the adjacent JSON artifacts.
