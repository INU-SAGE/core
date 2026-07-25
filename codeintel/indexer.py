from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass
from functools import lru_cache
import os
from pathlib import Path
import re
import stat
from typing import ClassVar


SOURCE_SUFFIXES: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".c": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".h": "c",
    ".hpp": "cpp",
    ".go": "go",
    ".rs": "rust",
    ".php": "php",
    ".rb": "ruby",
    ".json": "json",
}

# Source and security-relevant configuration formats retained for source-hint/SAST scans.
SCAN_SUFFIXES = frozenset(
    {
        *SOURCE_SUFFIXES,
        ".vue",
        ".html",
        ".htm",
        ".xml",
        ".jsp",
        ".ejs",
        ".hbs",
        ".twig",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".conf",
        ".config",
        ".properties",
        ".env",
        ".sql",
        ".sh",
        ".bash",
        ".zsh",
    }
)

SCAN_FILE_NAMES = frozenset(
    {
        ".env",
        ".htaccess",
        "Dockerfile",
        "Makefile",
        "Procfile",
        "Rakefile",
        "Cargo.toml",
        "go.mod",
        "package.json",
        "pom.xml",
        "pyproject.toml",
        "requirements.txt",
    }
)

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".sage_cache",
        ".tox",
        ".nox",
        ".venv",
        "venv",
        "node_modules",
        "dist",
        "build",
        "artifacts",
    }
)


def looks_binary(data: bytes) -> bool:
    """Return True for NUL/control-heavy data while leaving UTF-8 source untouched."""
    if not data:
        return False
    if b"\x00" in data:
        return True
    sample = data[:8192]
    control_count = sum(byte < 32 and byte not in {8, 9, 10, 12, 13} for byte in sample)
    return (control_count / len(sample)) > 0.30


@dataclass
class RepositoryIndexer:
    max_file_size_bytes: int = 512_000

    _SOURCE_SUFFIXES: ClassVar[dict[str, str]] = SOURCE_SUFFIXES
    _SCAN_SUFFIXES: ClassVar[frozenset[str]] = SCAN_SUFFIXES
    _SCAN_FILE_NAMES: ClassVar[frozenset[str]] = SCAN_FILE_NAMES
    _SKIP_DIRS: ClassVar[frozenset[str]] = SKIP_DIRS

    def index(self, root: str) -> dict:
        repo_root = Path(root).expanduser().resolve()
        files: list[dict] = []
        symbols: list[dict] = []
        languages: dict[str, int] = {}
        texts: dict[str, str] = {}
        file_stats: dict[str, tuple[int, int]] = {}
        dir_stats: dict[str, int] = {}

        if not repo_root.is_dir():
            return self._empty_index(repo_root)

        for dir_path, dir_names, file_names in os.walk(repo_root, topdown=True, followlinks=False):
            current_dir = Path(dir_path)
            dir_names[:] = sorted(
                name
                for name in dir_names
                if name not in self._SKIP_DIRS and not (current_dir / name).is_symlink()
            )
            file_names.sort()

            rel_dir = current_dir.relative_to(repo_root).as_posix()
            if rel_dir == ".":
                rel_dir = ""
            try:
                dir_stats[rel_dir] = current_dir.stat().st_mtime_ns
            except OSError:
                continue

            for file_name in file_names:
                path = current_dir / file_name
                if path.is_symlink():
                    continue
                suffix = path.suffix.lower()
                language = self._SOURCE_SUFFIXES.get(suffix)
                if language is None and suffix not in self._SCAN_SUFFIXES and file_name not in self._SCAN_FILE_NAMES:
                    continue

                try:
                    file_stat = path.stat()
                except OSError:
                    continue
                if not stat.S_ISREG(file_stat.st_mode):
                    continue

                rel_path = path.relative_to(repo_root).as_posix()
                file_stats[rel_path] = (file_stat.st_mtime_ns, file_stat.st_size)
                if file_stat.st_size > self.max_file_size_bytes:
                    continue

                data = self._read_bounded(path)
                if data is None or looks_binary(data):
                    continue
                text = data.decode("utf-8", errors="ignore")
                texts[rel_path] = text

                if language is None:
                    continue
                languages[language] = languages.get(language, 0) + 1
                files.append({"path": rel_path, "language": language})
                symbols.extend(self._extract_symbols(text=text, rel_path=rel_path, language=language))

        return {
            "root": str(repo_root),
            "files": files,
            "symbols": symbols,
            "languages": languages,
            # Private runtime fields let CodeRunner reuse the same traversal/read for SAST and
            # validate the cache without serializing source text into execution results.
            "_texts": texts,
            "_fingerprint": {
                "root": str(repo_root),
                "files": file_stats,
                "dirs": dir_stats,
            },
        }

    def is_current(self, root: str, index: dict) -> bool:
        """Check cached index metadata without re-reading file contents or walking the tree."""
        repo_root = Path(root).expanduser().resolve()
        fingerprint = index.get("_fingerprint", {}) if isinstance(index, dict) else {}
        if str(fingerprint.get("root", "")) != str(repo_root):
            return False

        dirs = fingerprint.get("dirs", {})
        files = fingerprint.get("files", {})
        if not isinstance(dirs, dict) or not isinstance(files, dict):
            return False

        for rel_dir, expected_mtime_ns in dirs.items():
            path = repo_root / rel_dir if rel_dir else repo_root
            try:
                if path.stat().st_mtime_ns != int(expected_mtime_ns):
                    return False
            except OSError:
                return False

        for rel_path, expected in files.items():
            try:
                expected_mtime_ns, expected_size = expected
                current = (repo_root / rel_path).stat()
            except (OSError, TypeError, ValueError):
                return False
            if (current.st_mtime_ns, current.st_size) != (int(expected_mtime_ns), int(expected_size)):
                return False
        return True

    def _read_bounded(self, path: Path) -> bytes | None:
        try:
            with path.open("rb") as handle:
                data = handle.read(self.max_file_size_bytes + 1)
        except OSError:
            return None
        if len(data) > self.max_file_size_bytes:
            return None
        return data

    @staticmethod
    def _empty_index(repo_root: Path) -> dict:
        return {
            "root": str(repo_root),
            "files": [],
            "symbols": [],
            "languages": {},
            "_texts": {},
            "_fingerprint": {"root": str(repo_root), "files": {}, "dirs": {}},
        }

    def _extract_symbols(self, text: str, rel_path: str, language: str) -> list[dict]:
        patterns = self._patterns_for(language)
        symbols: list[dict] = []
        seen: set[tuple[str, int, str]] = set()
        newline_offsets = [index for index, character in enumerate(text) if character == "\n"]
        for kind, pattern in patterns:
            for match in pattern.finditer(text):
                name = match.group("name").strip()
                line = bisect_right(newline_offsets, match.start("name")) + 1
                key = (name, line, kind)
                if not name or key in seen:
                    continue
                seen.add(key)
                symbols.append(
                    {
                        "name": name,
                        "kind": kind,
                        "path": rel_path,
                        "line": line,
                        "language": language,
                    }
                )
        return symbols

    @staticmethod
    @lru_cache(maxsize=None)
    def _patterns_for(language: str) -> tuple[tuple[str, re.Pattern[str]], ...]:
        common_class = r"^\s*class\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)"
        by_language: dict[str, list[tuple[str, str]]] = {
            "python": [
                ("class", common_class),
                ("function", r"^\s*def\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\("),
            ],
            "javascript": [
                ("class", common_class),
                ("function", r"^\s*function\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*\("),
                ("function", r"^\s*const\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\("),
            ],
            "typescript": [
                ("class", common_class),
                ("function", r"^\s*function\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*\("),
                ("function", r"^\s*export\s+function\s+(?P<name>[A-Za-z_$][A-Za-z0-9_$]*)\s*\("),
            ],
            "java": [
                ("class", common_class),
                (
                    "method",
                    r"^\s*(?:public|private|protected)?\s*(?:static\s+)?[A-Za-z0-9_<>\[\]]+\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\(",
                ),
            ],
            "c": [
                (
                    "function",
                    r"^\s*[A-Za-z_][A-Za-z0-9_\s\*]*\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{",
                ),
            ],
            "cpp": [
                ("class", common_class),
                (
                    "function",
                    r"^\s*[A-Za-z_:~][A-Za-z0-9_:<>\s\*&~]*\s+(?P<name>[A-Za-z_~][A-Za-z0-9_:~]*)\s*\([^;]*\)\s*(?:const\s*)?\{",
                ),
            ],
            "go": [
                ("function", r"^\s*func\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\("),
                ("type", r"^\s*type\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s+struct\b"),
            ],
            "rust": [
                ("function", r"^\s*fn\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\("),
                ("struct", r"^\s*struct\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b"),
            ],
            "php": [
                ("function", r"^\s*function\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*\("),
                ("variable", r"\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*="),
            ],
        }
        return tuple((kind, re.compile(pattern, re.MULTILINE)) for kind, pattern in by_language.get(language, []))
