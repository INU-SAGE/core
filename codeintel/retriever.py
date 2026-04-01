from __future__ import annotations

from pathlib import Path


class CodeSnippetRetriever:
    def snippet(self, repo_root: str, rel_path: str, line: int, context: int = 4) -> str:
        path = Path(repo_root) / rel_path
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            return ""

        line_number = max(1, int(line))
        start = max(1, line_number - context)
        end = min(len(lines), line_number + context)
        snippet_lines = []
        for idx in range(start, end + 1):
            snippet_lines.append(f"{idx}: {lines[idx - 1]}")
        return "\n".join(snippet_lines)
