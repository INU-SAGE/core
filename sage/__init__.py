from __future__ import annotations

from pathlib import Path


# Allow installed/runtime imports like `sage.core`, `sage.app`, and similar
# while the actual package directories still live at the project root.
_PKG_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _PKG_DIR.parent

__path__ = [str(_PKG_DIR), str(_PROJECT_ROOT)]

