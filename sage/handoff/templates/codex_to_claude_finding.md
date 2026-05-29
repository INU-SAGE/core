---
handoff_type: finding_candidate
id: {{ id }}
stage: recon
created_by: codex
target_type: {{ target_type }}
target: {{ target }}
scope_status: {{ scope_status }}
confidence: {{ confidence }}
risk_guess: {{ risk_guess }}
vuln_class: {{ vuln_class }}
status: needs_validation
---

# Finding Candidate: {{ title }}

## 1. Summary

{{ summary }}

## 2. Scope Check

- Scope status: `{{ scope_status }}`
- Allowed target: {{ allowed_target }}
- Excluded target: {{ excluded_target }}
- Potential safety issue: {{ potential_safety_issue }}
- Required caution: {{ required_caution }}

## 3. Affected Surface

- URL / Route: {{ route }}
- HTTP Method: {{ method }}
- File path: {{ file }}
- Function / Method: {{ function }}
- Parameter: {{ parameter }}
- Required auth: {{ auth_required }}
- Required role: {{ role_required }}
- Trigger condition: {{ trigger_condition }}

## 4. Evidence

### 4.1 Code Evidence

```text
File: {{ code_file }}
Line: {{ code_line }}
Function: {{ code_function }}
Snippet summary: {{ code_snippet_summary }}
```

### 4.2 Data Flow

```text
Source: {{ source }}
↓
Intermediate processing: {{ intermediate_processing }}
↓
Sanitizer / Validator: {{ sanitizer }}
↓
Sink: {{ sink }}
```

### 4.3 Runtime / Request Evidence

```http
{{ runtime_request }}
```

Observed behavior:

```text
{{ observed_behavior }}
```

## 5. Security Controls Observed

- Auth check: {{ auth_check }}
- Authorization check: {{ authorization_check }}
- CSRF / nonce check: {{ csrf_check }}
- Input validation: {{ input_validation }}
- Sanitization: {{ sanitization }}
- Output escaping: {{ output_escaping }}
- Rate limit: {{ rate_limit }}
- Logging / detection: {{ logging_detection }}

## 6. Why This May Be Vulnerable

{{ why_vulnerable }}

## 7. Why This May Be False Positive

{{ why_false_positive }}

## 8. Validation Questions for Claude

{{ validation_questions }}

## 9. Recommended Next Checks

{{ recommended_next_checks }}

## 10. Do Not Do

{{ do_not_do }}
