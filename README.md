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
sage verify <target>
sage mcp-audit <target>
sage tools
sage check
sage llm-check
sage tui [target]
```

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
