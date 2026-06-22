from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path

from sage.codeintel.indexer import RepositoryIndexer
from sage.codeintel.retriever import CodeSnippetRetriever
from sage.codeintel.symbols import SymbolSearcher


@dataclass
class CodeRunner:
    indexer: RepositoryIndexer = field(default_factory=RepositoryIndexer)
    searcher: SymbolSearcher = field(default_factory=SymbolSearcher)
    retriever: CodeSnippetRetriever = field(default_factory=CodeSnippetRetriever)
    _cache: dict[str, dict] = field(default_factory=dict)

    def _load_index(self, root: str) -> dict:
        resolved_root = str(Path(root).expanduser().resolve())
        if resolved_root not in self._cache:
            self._cache[resolved_root] = self.indexer.index(resolved_root)
        return self._cache[resolved_root]

    def run(self, step: dict, tool: dict) -> dict:
        runner_cfg = tool.get("runners", {}).get("builtin_code", {})
        kind = str(runner_cfg.get("kind", "")).strip().lower()
        target = str(step.get("target", "")).strip()
        if not target:
            return self._error("missing target path")

        root = Path(target).expanduser()
        if not root.exists() or not root.is_dir():
            return self._error(f"repo target not found: {target}")

        if kind == "repo_index":
            return self._run_repo_index(str(root))
        if kind == "symbol_search":
            return self._run_symbol_search(str(root), step.get("params", {}) or {})
        return self._error(f"unsupported builtin_code kind: {kind}")

    def _run_repo_index(self, root: str) -> dict:
        index = self._load_index(root)
        observations = [{"type": "repo", "value": str(Path(root).resolve()), "confidence": 0.95}]
        observations.append(
            {
                "type": "source_file_count",
                "value": str(len(index.get("files", []))),
                "confidence": 0.9,
            }
        )
        for language, count in sorted(index.get("languages", {}).items()):
            observations.append(
                {
                    "type": "language",
                    "value": f"{language}:{count}",
                    "confidence": 0.8,
                }
            )

        top_symbols = index.get("symbols", [])[:15]
        for symbol in top_symbols:
            observations.append(
                {
                    "type": "symbol",
                    "value": f"{symbol.get('kind')}:{symbol.get('name')}@{symbol.get('path')}:{symbol.get('line')}",
                    "confidence": 0.72,
                }
            )
        risky_symbols = self.searcher.top_risky_symbols(index=index, limit=10)
        for symbol in risky_symbols:
            observations.append(
                {
                    "type": "risky_symbol",
                    "value": (
                        f"{symbol.get('name')}@{symbol.get('path')}:{symbol.get('line')}"
                        f" score={symbol.get('risk_score', 0)}"
                    ),
                    "confidence": 0.82,
                }
            )

        summary = {
            "root": index.get("root"),
            "file_count": len(index.get("files", [])),
            "symbol_count": len(index.get("symbols", [])),
            "languages": index.get("languages", {}),
            "top_risky_symbols": [
                {
                    "name": item.get("name"),
                    "path": item.get("path"),
                    "line": item.get("line"),
                    "risk_score": item.get("risk_score", 0),
                }
                for item in risky_symbols[:5]
            ],
        }
        return {
            "observations": observations,
            "stdout": json.dumps(summary, indent=2, ensure_ascii=True),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin_code",
        }

    def _run_symbol_search(self, root: str, params: dict) -> dict:
        query = str(params.get("query", "")).strip()
        if not query:
            return self._error("symbol_search requires params.query")
        index = self._load_index(root)
        matches = self.searcher.search(index=index, query=query, limit=int(params.get("limit", 10) or 10))
        observations: list[dict] = []
        for match in matches:
            observations.append(
                {
                    "type": "symbol_match",
                    "value": (
                        f"{match.get('kind')}:{match.get('name')}@{match.get('path')}:{match.get('line')}"
                        f" risk={match.get('risk_score', 0)}"
                    ),
                    "confidence": 0.85,
                }
            )
            if int(match.get("risk_score", 0)) > 0:
                observations.append(
                    {
                        "type": "risky_symbol",
                        "value": (
                            f"{match.get('name')}@{match.get('path')}:{match.get('line')}"
                            f" score={match.get('risk_score', 0)}"
                        ),
                        "confidence": 0.84,
                    }
                )
            snippet = self.retriever.snippet(
                repo_root=index.get("root", root),
                rel_path=str(match.get("path", "")),
                line=int(match.get("line", 1)),
                context=3,
            )
            if snippet:
                observations.append(
                    {
                        "type": "code_snippet",
                        "value": f"{match.get('path')}:{match.get('line')}\n{snippet}",
                        "confidence": 0.7,
                    }
                )

        payload = {
            "query": query,
            "matches": matches,
        }
        return {
            "observations": observations,
            "stdout": json.dumps(payload, indent=2, ensure_ascii=True),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin_code",
        }

    @staticmethod
    def _error(message: str) -> dict:
        return {
            "observations": [],
            "stdout": "",
            "stderr": message,
            "exit_code": 2,
            "runner": "builtin_code",
        }
