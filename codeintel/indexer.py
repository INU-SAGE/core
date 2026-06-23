from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re


@dataclass
class RepositoryIndexer:
    _SOURCE_SUFFIXES: dict[str, str] = None  # type: ignore[assignment]
    _SKIP_DIRS: set[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self._SOURCE_SUFFIXES is None:
            self._SOURCE_SUFFIXES = {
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
                ".json": "json",
            }
        if self._SKIP_DIRS is None:
            self._SKIP_DIRS = {
                ".git",
                ".hg",
                ".svn",
                "__pycache__",
                ".mypy_cache",
                ".pytest_cache",
                ".venv",
                "venv",
                "node_modules",
                "dist",
                "build",
                "artifacts",
            }

    def index(self, root: str) -> dict:
        repo_root = Path(root).expanduser().resolve()
        files: list[dict] = []
        symbols: list[dict] = []
        languages: dict[str, int] = {}

        for path in sorted(repo_root.rglob("*")):
            if not path.is_file():
                continue
            if self._should_skip(path, repo_root):
                continue
            language = self._SOURCE_SUFFIXES.get(path.suffix.lower())
            if not language:
                continue
            rel_path = path.relative_to(repo_root).as_posix()
            languages[language] = languages.get(language, 0) + 1
            files.append({"path": rel_path, "language": language})
            symbols.extend(self._extract_symbols(path=path, repo_root=repo_root, language=language))

        return {
            "root": str(repo_root),
            "files": files,
            "symbols": symbols,
            "languages": languages,
        }

    def _should_skip(self, path: Path, repo_root: Path) -> bool:
        parts = path.relative_to(repo_root).parts[:-1]
        return any(part in self._SKIP_DIRS for part in parts)

    def _extract_symbols(self, path: Path, repo_root: Path, language: str) -> list[dict]:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        patterns = self._patterns_for(language)
        rel_path = path.relative_to(repo_root).as_posix()
        symbols: list[dict] = []
        seen: set[tuple[str, int, str]] = set()
        for kind, pattern in patterns:
            for match in re.finditer(pattern, text, re.MULTILINE):
                name = match.group("name").strip()
                line = text.count("\n", 0, match.start()) + 1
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
    def _patterns_for(language: str) -> list[tuple[str, str]]:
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
        return by_language.get(language, [])
