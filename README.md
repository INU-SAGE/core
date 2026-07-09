# SAGE

SAGE is a local-first security exploration tool for web targets, repositories, and MCP servers. It combines structured tool execution, adaptive planning, evidence tracking, and staged LLM review in a terminal-friendly workflow.

## Highlights

- adaptive planning with primary and secondary LLM roles
- dedicated MCP audit flow for `initialize`, `tools/list`, `resources/list`, `prompts/list`, and `tools/call`
- evidence, claims, snapshots, and verification outputs written under `artifacts/`
- terminal UI for scans, artifact review, and local LLM chat
- Docker-based local packaging path

## Quick Start

Install in editable mode:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -U pip setuptools wheel
python3 -m pip install -e . --no-build-isolation
```

Open the TUI:

```bash
sage
```

Run a target workflow:

```bash
sage run http://localhost:5001/
```

Run with explicit CRS candidate and budget limits:

```bash
sage run http://localhost:5001/ --max-candidates 5 --llm-budget-usd 0.50
```

Run a web target with local source context first:

```bash
sage run http://localhost:5001/ --context ./app.py --description "Dreamhack token challenge" --instruction "find flag"
```

Run gated PoC handoff artifacts, or authorized wargame flag-capture behavior:

```bash
sage run http://localhost:5001/ --poc
sage run http://localhost:5001/ --wargame
```

Run without remote LLM calls for sensitive environments:

```bash
sage verify http://localhost:5001/ --offline
sage run http://localhost:5001/ --offline --context ./app.py
sage run http://localhost:5001/ --offline --poc
```

Offline mode disables planner LLM calls and forces verification/review/PoC judgment to local Ollama BaronLLM. Local `--context` files or repositories are still readable; SAGE uses deterministic repo/web analysis, writes compact `offline_focus.json`, and sends only top candidate evidence slices to the local verifier.
Plain `--offline` is conservative: no automatic exploit PoC execution, with passive discovery and safe validation as the default. Use `--offline --poc` only for explicitly approved internal PoC evidence generation. `--wargame` remains the aggressive CTF/flag-capture mode.

Offline mode follows a ZAP-style split:

- passive scan: extract services, endpoints, forms, parameters, headers, JS/API routes, and deterministic candidate signals
- active probe planning: generate scoped validation requests by `safe`/`normal`/`exploit` profile
- evidence scoring: rank response markers, reflections, auth signals, and vulnerability observations
- local verification: ask BaronLLM to judge compact top-candidate evidence bundles

Run an MCP audit:

```bash
sage mcp-audit http://127.0.0.1:3304/mcp
```

## LLM Roles

SAGE supports per-role routing through environment variables.

- `SAGE_PLANNER_LLM_*`: primary planner
- `SAGE_PLANNER_SECONDARY_LLM_*`: planner review
- `SAGE_VERIFY_LLM_*`: shared verification fallback
- `SAGE_REVIEW_PRIMARY_LLM_*`: result verification stage
- `SAGE_REVIEW_SECONDARY_LLM_*`: optional middle verification stage
- `SAGE_POC_LLM_*`: final PoC-oriented judgment
- `SAGE_CHAT_LLM_*`: TUI chat

## Candidate-Driven CRS Core

SAGE's main workflow follows a RoboDuck-style candidate-driven CRS shape without copying RoboDuck code or running large agent swarms.
SAGE first collects deterministic evidence, converts it into a ranked bug-candidate queue, keeps only the configured top candidates, and records the queue in `candidates.json`.
Patch generation is off by default; enable it only for separate experiments.

Useful controls:

- `--max-candidates N`: keep the top N candidates for triage
- `--llm-budget-usd N`: annotate the run with a soft LLM budget
- `SAGE_MAX_LLM_CALLS`: intended maximum LLM calls for budget-aware extensions
- `SAGE_ENABLE_PATCH_GENERATION=1`: explicitly opt into future patch-generation paths

Recommended `Codex -> Claude -> Codex` split:

- `SAGE_PLANNER_LLM_*`: Codex
- `SAGE_PLANNER_SECONDARY_LLM_*`: Claude
- `SAGE_REVIEW_PRIMARY_LLM_*`: Claude
- leave `SAGE_REVIEW_SECONDARY_LLM_*` unset
- `SAGE_POC_LLM_*`: Codex

Start from the included template:

```bash
cp .env.codex-claude.example .env
```

Then update the actual endpoint URLs, model names, and API keys for your environment.

## CLI

```bash
sage run <target>
sage run <target> --handoff --handoff-dir artifacts/handoff
sage run <target> --context ./app.py --description "problem or website notes"
sage run <target> --poc
sage run <target> --handoff --wargame
sage verify <target> --offline
sage verify <target>
sage mcp-audit <target>
sage handoff list
sage handoff show SAGE-FINDING-0001
sage tools
sage check
sage llm-check
sage tui [target]
```

## Handoff Packets

SAGE can write structured Codex -> Claude -> Codex handoff artifacts when `--handoff` is enabled.
The flow stores a candidate finding, validation decision, PoC plan, and PoC result under:

```text
artifacts/handoff/<finding-id>/
```

Each handoff directory contains Markdown packets with YAML frontmatter:

- `01_candidate.md`: Codex recon candidate for Claude validation
- `02_validation.md`: validation decision and safety constraints
- `03_poc_plan.md`: harmless marker-based PoC plan, only after validator approval
- `04_poc_result.md`: PoC result/evidence summary when auto result writing is enabled
- `evidence/`: baseline/test/diff evidence files for future PoC execution

PoC execution is gated by scope, validation decision, `poc_allowed`, human approval flags, and safety constraints.
When allowed, SAGE writes baseline/test/diff files under `evidence/`.
Use `--no-auto-poc` to stop after writing the approved PoC plan.
Use `--wargame` only for explicitly authorized challenge targets; it keeps scope enforcement but allows scoped flag-capture PoC behavior.
Use `--poc` when you want the handoff/PoC path without wargame flag-capture relaxation.
All runlog entries include a fixed `execution_step` packet with `id`, `actor`, `tool`, `target`, `params`, `purpose`, expected evidence, safety metadata, dependencies, and status.

Inside the TUI:

- `Target>`: enter a file path or web target
- `Tab`: switch between target and chat input
- `j` / `k`: scroll chat when the chat input is empty
- `q`: quit

## Docker

Build and run the local image:

```bash
docker build -t sage:local .
docker run --rm sage:local
```

## Release Check

Run the local release gate:

```bash
./scripts/release_check.sh
```

## Artifacts

Runs write outputs under target-scoped artifact directories:

```text
artifacts/<target>/run-001
artifacts/<target>/latest
artifacts/<target>/mcp-audit-001
artifacts/<target>/latest-mcp-audit
```

Typical files:

- `report.md`
- `report.html`
- `candidates.json`
- `offline_focus.json`
- `runlog.json`
- `runlog.summary.md`
- `snapshot.json`
- `verification.json`
- `verification.md`
- `mcp_audit.md`
- `mcp_evidence.json`
