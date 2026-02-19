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
```

Reports are written to `artifacts/<target>/report.md` and `artifacts/<target>/report.html`.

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
