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
sage run <target> --handoff --wargame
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
- `runlog.json`
- `runlog.summary.md`
- `snapshot.json`
- `verification.json`
- `verification.md`
- `mcp_audit.md`
- `mcp_evidence.json`
