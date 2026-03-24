# SAGE

Smart Automated Guardian Engine (SAGE) is a local-first web security exploration tool with a terminal UI.

## Current Flow

- Run `sage` to open the TUI.
- Enter a local file path or a web target such as `http://localhost:5001/`.
- SAGE explores the target, revisits discovered endpoints, records evidence, and writes reports under `artifacts/`.
- You can use the built-in chat panel to ask the local LLM about the current run state.

## Setup

Run from the parent directory of this folder:

```bash
cd ~/Documents/졸작
python3 -m sage.app.main --help
```

To make `sage` open this project TUI directly, add this alias to `~/.zshrc`:

```bash
alias sage='cd ~/Documents/졸작 && python3 -m sage.app.main'
```

Then reload your shell:

```bash
source ~/.zshrc
```

## Usage

Start the UI:

```bash
sage
```

Inside the TUI:

- `Target>`: enter a file path or `http://...` target, then press `Enter`
- `Tab`: switch between target input and chat input
- `Chat>`: ask questions about the current run
- `j` / `k`: scroll chat when the chat input is empty
- `q`: quit

You can still run the CLI directly if needed:

```bash
cd ~/Documents/졸작
python3 -m sage.app.main run "http://localhost:5001/"
python3 -m sage.app.main verify "http://localhost:5001/"
python3 -m sage.app.main llm-check
```

## Local LLM

SAGE auto-detects a local LLM endpoint at:

- `http://127.0.0.1:11434` for Ollama
- `http://127.0.0.1:8000/v1` for an OpenAI-compatible server

If Ollama is installed, SAGE will try to start it automatically. If no local endpoint is reachable, verification and chat fall back or show an unavailable message.

## Output

Each run is written under a target-specific directory:

```text
artifacts/<target>/run-001
artifacts/<target>/run-002
artifacts/<target>/latest
```

`latest` is what the TUI reads while a scan is running.

Typical files:

- `report.md`
- `report.html`
- `runlog.json`
- `runlog.summary.md`
- `snapshot.json`
- `verification.json`
- `verification.md`
