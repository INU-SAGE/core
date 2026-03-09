# SAGE

Smart Automated Guardian Engine (SAGE) scaffold based on the architecture notes in `vs/` and `agents/tool_reports/`.

Goals:
- Lightweight install, deep analysis.
- Local-first execution with on-demand containers.
- Evidence-backed knowledge graph and reporting.

This directory provides a minimal, runnable skeleton so the rest of the implementation can be filled in.

## Current Status

- Implemented: CLI run loop, tool registry, local/container execution path, evidence ledger, basic adaptive fallback planning, markdown/html reporting.
- In progress: richer parsers, stronger policy engine, full TUI, deeper test coverage.

## Quick Start (dev)

Run from the parent directory of this folder:

```bash
cd ..
python3 -m sage.app.main --help
python3 -m sage.app.main tools
python3 -m sage.app.main run localhost --profile safe
python3 -m sage.app.main verify localhost --profile safe --min-score 70
python3 -m sage.app.main run localhost --profile safe --resume --scenario default --scope localhost
python3 -m sage.app.main tui localhost
```

Reports are written to `artifacts/<target>/report.md` and `artifacts/<target>/report.html`.
Verification outputs are written to `artifacts/<target>/verification.json` and `artifacts/<target>/verification.md`.
Snapshots and run logs are written to `artifacts/<target>/snapshot.json`, `runlog.json`, and `runlog.summary.md`.

## Local AI Verifier (Qwen2.5-Coder)

SAGE can use either an OpenAI-compatible local endpoint or Ollama's native local API.

Ollama (recommended for local Qwen2.5-Coder):

```bash
export SAGE_LLM_PROVIDER="ollama"
export SAGE_LLM_BASE_URL="http://127.0.0.1:11434"
export SAGE_LLM_MODEL="qwen2.5-coder"
export SAGE_LLM_API_KEY=""
```

OpenAI-compatible local endpoint (vLLM / LM Studio / etc):

```bash
export SAGE_LLM_PROVIDER="openai"
export SAGE_LLM_BASE_URL="http://127.0.0.1:8000/v1"
export SAGE_LLM_MODEL="qwen2.5-coder"
export SAGE_LLM_API_KEY=""
```

Quick connectivity check:

```bash
python3 -m sage.app.main llm-check
```

## GitHub Upload

```bash
git init
git add .
git commit -m "feat: initial SAGE 70-percent implementation"
git branch -M main
git remote add origin <YOUR_GITHUB_REPO_URL>
git push -u origin main
```

## Structure

See `docs/ARCHITECTURE.md` and `docs/TOOLING.md`.
