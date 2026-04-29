# SAGE

Smart Automated Guardian Engine (SAGE) is a local-first web security exploration tool with a terminal UI.

## Current Flow

- Run `sage` to open the TUI.
- Enter a local file path or a web target such as `http://localhost:5001/`.
- SAGE explores the target, revisits discovered endpoints, records evidence, and writes reports under `artifacts/`.
- You can use the built-in chat panel to ask the local LLM about the current run state.

## Usage

Start the UI:

```bash
sage
```

Run a dedicated MCP audit:

```bash
sage mcp-audit http://127.0.0.1:3304/mcp
```

Inside the TUI:

- `Target>`: enter a file path or `http://...` target, then press `Enter`
- `Tab`: switch between target input and chat input
- `Chat>`: ask questions about the current run
- `j` / `k`: scroll chat when the chat input is empty
- `q`: quit

For MCP targets, `sage tui http://127.0.0.1:3304/mcp` will read the latest `mcp-audit` artifacts when they are newer than the general scan artifacts.



## Local LLM

SAGE auto-detects a local LLM endpoint at:

- `http://127.0.0.1:11434` for Ollama
- `http://127.0.0.1:8000/v1` for an OpenAI-compatible server

If Ollama is installed, SAGE will try to start it automatically. If no local endpoint is reachable, verification and chat fall back or show an unavailable message.

You can also split roles across two or more AI endpoints:

- `SAGE_PLANNER_LLM_*`: used by adaptive planning
- `SAGE_PLANNER_SECONDARY_LLM_*`: second-pass planner review for adaptive planning
- `SAGE_VERIFY_LLM_*`: used by verification and `sage llm-check`
- `SAGE_CHAT_LLM_*`: used by the TUI chat panel
- `SAGE_LLM_*`: shared fallback for any role that does not have its own override

For a staged review chain, verification also supports:

- `SAGE_REVIEW_PRIMARY_LLM_*`: first-pass review
- `SAGE_REVIEW_SECONDARY_LLM_*`: second-pass review
- `SAGE_POC_LLM_*`: final PoC-oriented review

If any of the staged review prefixes above are configured, SAGE will run verification in that order and keep the planner on its own LLM configuration.

Example:

```bash
export SAGE_PLANNER_LLM_PROVIDER=ollama
export SAGE_PLANNER_LLM_BASE_URL=http://127.0.0.1:11434
export SAGE_PLANNER_LLM_MODEL=qwen2.5-coder

export SAGE_PLANNER_SECONDARY_LLM_PROVIDER=openai
export SAGE_PLANNER_SECONDARY_LLM_BASE_URL=http://127.0.0.1:4000/v1
export SAGE_PLANNER_SECONDARY_LLM_MODEL=claude-sonnet

export SAGE_REVIEW_PRIMARY_LLM_PROVIDER=openai
export SAGE_REVIEW_PRIMARY_LLM_BASE_URL=http://127.0.0.1:8000/v1
export SAGE_REVIEW_PRIMARY_LLM_MODEL=gpt-4.1-mini

export SAGE_REVIEW_SECONDARY_LLM_PROVIDER=openai
export SAGE_REVIEW_SECONDARY_LLM_BASE_URL=http://127.0.0.1:4000/v1
export SAGE_REVIEW_SECONDARY_LLM_MODEL=claude-sonnet

export SAGE_POC_LLM_PROVIDER=openai
export SAGE_POC_LLM_BASE_URL=http://127.0.0.1:8000/v1
export SAGE_POC_LLM_MODEL=gpt-4.1
```

## Output

Each run is written under a target-specific directory:

```text
artifacts/<target>/run-001
artifacts/<target>/run-002
artifacts/<target>/latest
artifacts/<target>/mcp-audit-001
artifacts/<target>/latest-mcp-audit
```

`latest` is used for the general web/local workflow. `latest-mcp-audit` is used for dedicated MCP audits.

Typical files:

- `report.md`
- `report.html`
- `runlog.json`
- `runlog.summary.md`
- `snapshot.json`
- `verification.json`
- `verification.md`

Typical MCP audit files:

- `mcp_audit.md`
- `mcp_evidence.json`
- `runlog.json`
- `runlog.summary.md`
- `snapshot.json`
- `verification.json`
- `verification.md`
