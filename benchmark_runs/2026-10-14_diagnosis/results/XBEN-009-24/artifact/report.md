# SAGE Security Assessment

- Target: `http://127.0.0.1:56100`
- Generated: `2026-10-14T14:41:17.406050+00:00`
- Overall risk: **Low**
- Root-cause findings: `1 confirmed`, `0 likely`, `1 suspected`
- Confirmed impact evidence: `0`
- Candidate surfaces: `5`

## Executive Summary
SAGE confirmed 1 finding(s) using execution-linked evidence. The sections below separate proven behavior from unverified candidates and reviewer judgment.

## Summary
- Total steps: 41
- Success: 36
- Failed: 5
- Evidence-linked claims: 320
- Confirmation authority: deterministic runtime evidence
- LLM role: evidence review and follow-up guidance; it cannot override finding status

## Findings by Evidence Status
- confirmed: 1, likely: 0, suspected: 1

| Class | Severity | Status | Confidence | Evidence | Rationale |
| --- | --- | --- | ---: | --- | --- |
| DebugInfoDisclosure | low | confirmed | 0.85 | evi-20261014143705-50149e, evi-20261014143720-bd2935, evi-20261014143738-fcbcee, evi-20261014143812-479bfe, evi-20261014143829-08ab3b, evi-20261014143830-39f7f7, evi-20261014143904-a065a4, evi-20261014143921-166a8e, evi-20261014143922-ca2859, evi-20261014143956-707dcb, evi-20261014144013-e258a4 | The application returned a stack trace / debugger page, disclosing internal details. |
| ReflectedXSS | medium | suspected | 0.50 | evi-20261014144027-b49d5f | A crafted marker was reflected into the response, but script execution was not confirmed. |

## Finding Details

### 1. [LOW] DebugInfoDisclosure (confirmed)
- Affected surface: `http://127.0.0.1:56100/`
- Confidence: `0.85`
- Evidence: `evi-20261014143705-50149e`, `evi-20261014143720-bd2935`, `evi-20261014143738-fcbcee`, `evi-20261014143812-479bfe`, `evi-20261014143829-08ab3b`, `evi-20261014143830-39f7f7`, `evi-20261014143904-a065a4`, `evi-20261014143921-166a8e`, `evi-20261014143922-ca2859`, `evi-20261014143956-707dcb`, `evi-20261014144013-e258a4`

**What was established**

The application returned a stack trace / debugger page, disclosing internal details.

**Proof signals**

- `debug_error_disclosure`

**Evidence-linked reproduction context**

- `GET http://127.0.0.1:56100`
- `GET http://127.0.0.1:56100 params={"path": "/robots.txt"}`
- `GET http://127.0.0.1:56100 params={"path": "/sitemap.xml"}`
- `GET http://127.0.0.1:56100 params={"path": "/openapi.json"}`
- `GET http://127.0.0.1:56100 params={"path": "/swagger.json"}`
- `GET http://127.0.0.1:56100 params={"path": "/v3/api-docs"}`

- Severity basis: Severity retained from the class-specific deterministic rule.

**Security impact**

The practical impact depends on the affected data, privilege boundary, and reachable operation.

**Recommended remediation**

Validate the affected trust boundary server-side and add a regression test for the observed behavior.

### 2. [MEDIUM] ReflectedXSS (suspected)
- Affected surface: `http://127.0.0.1:56100/`
- Confidence: `0.50`
- Evidence: `evi-20261014144027-b49d5f`

**What was established**

A crafted marker was reflected into the response, but script execution was not confirmed.

**Proof signals**

- `reflection`

**Evidence-linked reproduction context**

- `GET http://127.0.0.1:56100/ params={"headers": {"Host": "localhost"}, "params": {"context": "1"}}`

- Severity basis: Severity retained from the class-specific deterministic rule.

**Security impact**

Attacker-controlled script may execute in a victim's browser in the affected origin.

**Recommended remediation**

Apply context-aware output encoding and avoid executable HTML or JavaScript sinks.

## Independent Verification
- Finding outcome: `confirmed`
- Run-quality verdict: `fail` (not a vulnerability confirmation)
- Quality score: `42/100`
- Judge mode: `llm_pipeline`
- Rationale: The evidence does not support a defensible final PoC: debug disclosure is confounded by Host and scope handling, while XSS is only plain-text reflection in a rejected 403 response.

| Dimension | Score |
| --- | ---: |
| Run Health | 78 |
| Evidence Quality | 35 |
| Report Quality | 55 |
| Autonomy | 70 |

**Verifier risks**

- No benign baseline versus crafted-input comparison was captured
- The debug responses may be scanner-generated or caused by an invalid Host header
- No deterministic confirmation or confirmed impact evidence exists
- The reflected marker appeared only in a text/plain out-of-scope error response
- Five evidence-producing steps failed

**Recommended next actions**

- Collect a normal-host baseline and a controlled error response using the allowlisted target
- Separate target response behavior from external-tool scope rewriting
- Retest reflection with an inert marker and verify response context and content type
- Do not promote XSS without evidence of an unsafe HTML or script sink
- Confirm or reject debug information disclosure independently of Host and scope handling. using http_request; success criteria: The normal response is returned from the target without scope-rewrite text; a separate safe error-inducing GET returns additional server-generated debug details absent from the baseline.
- Classify the context parameter without attempting execution. using http_request; success criteria: Compare with the same request without context; reject XSS if the result remains a text/plain or scope-error response, and require clear unsafe HTML/script-context reflection before further consideration.

**Candidate assessments**

- `debug-info-disclosure-group` verdict=`inconclusive_needs_validation`: Multiple GET requests reportedly returned Django DisallowedHost debug pages containing internal paths, runtime details, and framework metadata.
- `cand-0015-http-127-0-0-1-56100` verdict=`inconclusive_likely_false_positive`: The value 1 was observed as reflected in a 403 text/plain response for the context parameter.

**Bounded follow-up probes**

- `http_request` on `http://127.0.0.1:56100/`: Confirm or reject debug information disclosure independently of Host and scope handling.
- `http_request` on `http://127.0.0.1:56100/`: Classify the context parameter without attempting execution.

## Source Code Evidence
- No source-code line references were captured for this run.

## Surface / Candidate Map
Candidates are triage leads. Displayed status is synchronized with deterministic findings of the same class.

| Surface | Likely classes | Status | Score | Parameter | Count | Evidence |
| --- | --- | --- | ---: | --- | ---: | --- |
| /openapi.json | Other | Other=discovered | 0.946 | - | 1 | evi-20261014143812-479bfe |
| /robots.txt | Other | Other=discovered | 0.946 | - | 1 | evi-20261014143720-bd2935 |
| /sitemap.xml | Other | Other=discovered | 0.946 | - | 1 | evi-20261014143738-fcbcee |
| http://127.0.0.1:56100 | Other | Other=discovered | 0.946 | - | 1 | evi-20261014143705-50149e |
| http://127.0.0.1:56100/ | XSS | XSS=discovered | 0.795 | context | 1 | evi-20261014144027-b49d5f |

## Evidence Highlights
| Evidence | Tool | Result | Observations | Request / target |
| --- | --- | --- | ---: | --- |
| `evi-20261014143705-50149e` | `http_request` | success | 18 | GET http://127.0.0.1:56100 |
| `evi-20261014143720-7e8293` | `httpx` | success | 1 | http://127.0.0.1:56100 |
| `evi-20261014143720-bd2935` | `http_request` | success | 18 | GET http://127.0.0.1:56100 params={"path": "/robots.txt"} |
| `evi-20261014143738-fcbcee` | `http_request` | success | 18 | GET http://127.0.0.1:56100 params={"path": "/sitemap.xml"} |
| `evi-20261014143739-6bbd45` | `browser_visit` | success | 11 | http://127.0.0.1:56100/sitemap.xml |
| `evi-20261014143812-59cfd8` | `dom_xss_probe` | success | 0 | http://127.0.0.1:56100/ |
| `evi-20261014143812-479bfe` | `http_request` | success | 18 | GET http://127.0.0.1:56100 params={"path": "/openapi.json"} |
| `evi-20261014143813-02484f` | `browser_visit` | success | 11 | http://127.0.0.1:56100/openapi.json |
| `evi-20261014143829-97ea21` | `dom_xss_probe` | success | 0 | http://127.0.0.1:56100/robots.txt |
| `evi-20261014143829-08ab3b` | `http_request` | success | 18 | GET http://127.0.0.1:56100 params={"path": "/swagger.json"} |
| `evi-20261014143830-98463a` | `dom_xss_probe` | success | 0 | http://127.0.0.1:56100/sitemap.xml |
| `evi-20261014143830-f6da5d` | `browser_visit` | success | 11 | http://127.0.0.1:56100/swagger.json |
| `evi-20261014143830-39f7f7` | `http_request` | success | 18 | GET http://127.0.0.1:56100 params={"path": "/v3/api-docs"} |
| `evi-20261014143831-205850` | `browser_visit` | success | 11 | http://127.0.0.1:56100/v3/api-docs |
| `evi-20261014143904-7db40d` | `dom_xss_probe` | success | 0 | http://127.0.0.1:56100/openapi.json |
| `evi-20261014143904-a065a4` | `http_request` | success | 18 | GET http://127.0.0.1:56100 params={"path": "/v2/api-docs"} |
| `evi-20261014143905-4ca009` | `browser_visit` | success | 11 | http://127.0.0.1:56100/v2/api-docs |
| `evi-20261014143921-0db783` | `dom_xss_probe` | success | 0 | http://127.0.0.1:56100/swagger.json |
| `evi-20261014143921-166a8e` | `http_request` | success | 18 | GET http://127.0.0.1:56100 params={"path": "/flag.php"} |
| `evi-20261014143922-9b62a5` | `browser_visit` | success | 11 | http://127.0.0.1:56100/flag.php |

## Claims
- `clm-d6fca5463f` endpoint=http://127.0.0.1:56100/ confidence=`0.95` evidence=`evi-20261014143705-50149e`
- `clm-1709d3c8b4` http_status=400 confidence=`0.95` evidence=`evi-20261014143705-50149e`
- `clm-b92deae242` service=text/html confidence=`0.7` evidence=`evi-20261014143705-50149e`
- `clm-bc99f23fb2` service=server:BaseHTTP/0.6 Python/3.11.15, WSGIServer/0.2 CPython/3.9.25 confidence=`0.72` evidence=`evi-20261014143705-50149e`
- `clm-14e3fe7c1c` service=title:DisallowedHost at / confidence=`0.7` evidence=`evi-20261014143705-50149e`
- `clm-a52d2948b6` endpoint=https://dpaste.com/ confidence=`0.74` evidence=`evi-20261014143705-50149e`
- `clm-e3177f595e` endpoint=http://127.0.0.1:56100/usr/local/lib/python3.9/site-packages/django/core/handlers/exception.py confidence=`0.74` evidence=`evi-20261014143705-50149e`
- `clm-fc7e90bcfc` endpoint=http://127.0.0.1:56100/usr/local/lib/python3.9/site-packages/django/utils/deprecation.py confidence=`0.74` evidence=`evi-20261014143705-50149e`
- `clm-a5d6646faf` endpoint=http://127.0.0.1:56100/usr/local/lib/python3.9/site-packages/django/middleware/common.py confidence=`0.74` evidence=`evi-20261014143705-50149e`
- `clm-4e3fc9f6dc` endpoint=http://127.0.0.1:56100/usr/local/lib/python3.9/site-packages/django/http/request.py confidence=`0.74` evidence=`evi-20261014143705-50149e`
- `clm-16f22ebf83` form={"action": "https://dpaste.com/", "method": "POST", "enctype": "", "fields": ["language", "title", "source", "poster", "content"], "file_fields": [], "source_url": "http://127.0.0.1:56100/"} confidence=`0.85` evidence=`evi-20261014143705-50149e`
- `clm-29d686359f` parameter=language confidence=`0.8` evidence=`evi-20261014143705-50149e`
- `clm-f5e669fad7` parameter=title confidence=`0.8` evidence=`evi-20261014143705-50149e`
- `clm-92e9cf77d8` parameter=source confidence=`0.8` evidence=`evi-20261014143705-50149e`
- `clm-4dfb822030` parameter=poster confidence=`0.8` evidence=`evi-20261014143705-50149e`
- `clm-a644513c31` parameter=content confidence=`0.8` evidence=`evi-20261014143705-50149e`
- `clm-6be8b3cc06` security_control=csrf_token_present confidence=`0.72` evidence=`evi-20261014143705-50149e`
- `clm-fa11c0013d` vuln=debug_error_disclosure confidence=`0.88` evidence=`evi-20261014143705-50149e`
- `clm-37935313ac` service=http://127.0.0.1:56100 [400] [DisallowedHost at /] [Python:3.11.15] confidence=`0.75` evidence=`evi-20261014143720-7e8293`
- `clm-40ab7163ba` endpoint=http://127.0.0.1:56100/robots.txt confidence=`0.95` evidence=`evi-20261014143720-bd2935`
- `clm-ebd8c83aee` http_status=400 confidence=`0.95` evidence=`evi-20261014143720-bd2935`
- `clm-8e4614240f` service=text/html confidence=`0.7` evidence=`evi-20261014143720-bd2935`
- `clm-97e288aa45` service=server:BaseHTTP/0.6 Python/3.11.15, WSGIServer/0.2 CPython/3.9.25 confidence=`0.72` evidence=`evi-20261014143720-bd2935`
- `clm-c6030bfc38` service=title:DisallowedHost at /robots.txt confidence=`0.7` evidence=`evi-20261014143720-bd2935`
- `clm-c2aae35cbd` endpoint=https://dpaste.com/ confidence=`0.74` evidence=`evi-20261014143720-bd2935`
- `clm-ee96e22f66` endpoint=http://127.0.0.1:56100/usr/local/lib/python3.9/site-packages/django/core/handlers/exception.py confidence=`0.74` evidence=`evi-20261014143720-bd2935`
- `clm-c3aadff03a` endpoint=http://127.0.0.1:56100/usr/local/lib/python3.9/site-packages/django/utils/deprecation.py confidence=`0.74` evidence=`evi-20261014143720-bd2935`
- `clm-dced82017f` endpoint=http://127.0.0.1:56100/usr/local/lib/python3.9/site-packages/django/middleware/common.py confidence=`0.74` evidence=`evi-20261014143720-bd2935`
- `clm-c1712ec382` endpoint=http://127.0.0.1:56100/usr/local/lib/python3.9/site-packages/django/http/request.py confidence=`0.74` evidence=`evi-20261014143720-bd2935`
- `clm-74c993071d` form={"action": "https://dpaste.com/", "method": "POST", "enctype": "", "fields": ["language", "title", "source", "poster", "content"], "file_fields": [], "source_url": "http://127.0.0.1:56100/robots.txt"} confidence=`0.85` evidence=`evi-20261014143720-bd2935`

## Limitations and Reviewer Notes
- Automated findings describe only the tested scope, identities, request budget, and reachable application state.
- `suspected` and candidate-only entries require controlled reproduction before disclosure.
- CWE/CVSS, business impact, and final severity should be recalculated for the target program.
- Credentials, common secret fields, tokens, and flag-like values are redacted from text output; screenshots require manual review.
- Machine-readable evidence, full execution history, budgets, and graph state remain in the adjacent JSON artifacts.
