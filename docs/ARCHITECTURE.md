# SAGE Architecture (Scaffold)

This folder mirrors the intended architecture documented in `vs/sage-architecture.md`.

Key components:
- Core orchestration with planner/policy/execution.
- Embedded memory (KG + evidence + vector store).
- Tool manifest registry (`registry/tools.yaml`).
- Parsers that normalize tool output into observations.
- Reporting for attack-chain style summaries.
