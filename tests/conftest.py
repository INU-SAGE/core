from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
PROJECT_PARENT = PACKAGE_ROOT.parent

if str(PROJECT_PARENT) not in sys.path:
    sys.path.insert(0, str(PROJECT_PARENT))
if str(PACKAGE_ROOT) not in sys.path:
    # The console-script form (`pytest`) starts with .venv/bin on sys.path, unlike
    # `python -m pytest`. Keep test helper imports stable for both entrypoints.
    sys.path.insert(0, str(PACKAGE_ROOT))


@pytest.fixture(autouse=True)
def _isolate_os_environ():
    """Snapshot and fully restore ``os.environ`` around every test.

    Several code paths (notably ``sage.app.cli._load_project_env`` reading the real
    project ``.env``, and the offline-mode defaults) mutate ``os.environ`` with raw
    assignments that pytest's ``monkeypatch`` does not track. Without this fixture those
    mutations leak across test files and change behavior in later tests — for example
    leaking ``SAGE_PLANNER_LLM_*`` makes the planner take the LLM path and breaks its
    heuristic-fallback tests. Restoring the environment per test makes the full suite
    order-independent.
    """
    snapshot = dict(os.environ)
    try:
        yield
    finally:
        os.environ.clear()
        os.environ.update(snapshot)
