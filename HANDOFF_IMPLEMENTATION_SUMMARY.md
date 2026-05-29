# Handoff Implementation Summary

## Overview

Codex -> Claude -> Codex handoff packets were added so vulnerability candidates, validation decisions, PoC plans, PoC results, and evidence files can be preserved as structured artifacts.

## Added

- `sage/handoff/models.py`: dataclass models for `FindingCandidate`, `ValidationDecision`, `PocPlan`, and `PocResult`.
- `sage/handoff/renderer.py`: Markdown rendering with YAML frontmatter and readable sections.
- `sage/handoff/store.py`: artifact writer for `artifacts/handoff/{finding_id}/`.
- `sage/handoff/validator.py`: PoC gate for scope, validation decision, approval, and safety constraints.
- `sage/handoff/templates/`: four requested Markdown templates.
- `sage/handoff/examples/`: XSS, SQLi, IDOR, and LFI candidate examples.

## Orchestrator Flow

- `--handoff` enables handoff artifact generation.
- Recon evidence is converted into one or more `FindingCandidate` objects.
- Verification output is converted into `ValidationDecision`.
- Validator blocks unsafe PoC execution unless the decision and scope allow it.
- Approved PoC flow creates `PocPlan`, runs baseline/test HTTP requests, writes diff/evidence files, and stores `PocResult`.
- `--wargame` keeps scope enforcement but allows scoped challenge-style flag capture.

## Candidate Extraction Improvements

Candidate extraction now detects more than direct `vuln` observations:

- reflected parameter signals -> XSS candidates
- forms with interesting parameters -> XSS or SSRF candidates
- command-output markers -> RCE candidates
- file-read markers -> LFI candidates
- GraphQL/API/schema hints -> InfoLeak candidates
- object-id routes -> IDOR candidates
- repository risky symbols -> RCE, SQLi, AuthZ, InfoLeak, or LFI candidates

Multiple distinct findings can now be emitted in a single run.

## CLI

```bash
sage run <target> --handoff --handoff-dir artifacts/handoff
sage run <target> --handoff --wargame
sage verify <target> --handoff
sage handoff list
sage handoff show SAGE-FINDING-0001
```

## Tests

Added handoff model, renderer, store, validator, and orchestrator-flow tests.

Latest verification:

```text
193 passed in 5.81s
```
