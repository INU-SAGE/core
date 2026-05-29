from __future__ import annotations

from pathlib import Path


_PKG_DIR = Path(__file__).resolve().parent
_NESTED_PKG_DIR = _PKG_DIR / "sage"

__path__ = [str(_PKG_DIR), str(_NESTED_PKG_DIR)]
