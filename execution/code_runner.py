from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import threading

from sage.codeintel.indexer import RepositoryIndexer
from sage.codeintel.retriever import CodeSnippetRetriever
from sage.codeintel.symbols import SymbolSearcher
from sage.codeintel.route_context import extract_route_context
from sage.core import sast_scanner

@dataclass
class CodeRunner:
    indexer: RepositoryIndexer = field(default_factory=RepositoryIndexer)
    searcher: SymbolSearcher = field(default_factory=SymbolSearcher)
    retriever: CodeSnippetRetriever = field(default_factory=CodeSnippetRetriever)
    _cache: dict[str, dict] = field(default_factory=dict)
    _root_locks: dict[str, threading.Lock] = field(default_factory=dict, init=False, repr=False)
    _root_locks_guard: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def _load_index(self, root: str) -> dict:
        resolved_root = str(Path(root).expanduser().resolve())
        with self._root_locks_guard:
            root_lock = self._root_locks.setdefault(resolved_root, threading.Lock())

        # The lock is per repository: callers for the same root share one in-flight build,
        # while unrelated repositories remain independently indexable.
        with root_lock:
            cached = self._cache.get(resolved_root)
            if cached is not None:
                is_current = getattr(self.indexer, "is_current", None)
                if is_current is None or is_current(resolved_root, cached):
                    return cached
            indexed = self.indexer.index(resolved_root)
            indexed["_source_hints"] = self._source_hints(root=resolved_root, index=indexed)
            indexed.pop("_texts", None)
            self._cache[resolved_root] = indexed
            return indexed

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
        observations.extend(list(index.get("_source_hints", []) or []))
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

    def _source_hints(self, root: str, index: dict) -> list[dict]:
        hints: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def add(obs_type: str, value: str, confidence: float = 0.84) -> None:
            text = str(value or "").strip()
            if not text:
                return
            key = (obs_type, text)
            if key in seen:
                return
            seen.add(key)
            hints.append({"type": obs_type, "value": text, "confidence": confidence})

        texts = index.get("_texts", {}) if isinstance(index, dict) else {}
        if not isinstance(texts, dict):
            return hints
        for rel_path, raw_text in sorted(texts.items()):
            text = str(raw_text)
            lowered = text.lower()
            path_lower = rel_path.lower()

            for route in extract_route_context(rel_path, text):
                add(
                    "source_route",
                    (
                        f"{route['method']} {route['route']}"
                        f"@{route['file']}:{route['line']}"
                    ),
                    0.9,
                )

            if "dav on" in lowered:
                dav_path = self._nearest_directory_from_apache_conf(text, default="/")
                add("source_hint", f"webdav_enabled:{dav_path}", 0.92)
            if "allowoverride all" in lowered and "require all granted" in lowered:
                add("source_hint", f"web_directory_all_granted:{rel_path}", 0.78)
            if "session_start" in lowered and "$_session" in lowered:
                add("source_hint", f"php_session_usage:{rel_path}", 0.82)
            if "http_response_code(403)" in lowered:
                add("source_hint", f"access_control_403:{rel_path}", 0.84)
            if "file_get_contents('/flag')" in lowered or 'file_get_contents("/flag")' in lowered:
                add("source_hint", f"flag_file_read:{rel_path}:/flag", 0.94)

            for match in re.finditer(r"['\"](/?[A-Za-z0-9_.\-/]+\.php)['\"]", text):
                value = match.group(1)
                add("endpoint", value if value.startswith("/") else f"/{value}", 0.76)
            for match in re.finditer(r"['\"](/?flag(?:\.[A-Za-z0-9]+)?)['\"]", text, re.IGNORECASE):
                value = match.group(1)
                add("endpoint", value if value.startswith("/") else f"/{value}", 0.8)

            if path_lower.endswith(".json"):
                self._json_credential_hints(text=text, rel_path=rel_path, add=add)

            for sink_hint in sast_scanner.scan_source(text, rel_path):
                add(sink_hint["type"], sink_hint["value"], sink_hint["confidence"])

        return hints

    @staticmethod
    def _nearest_directory_from_apache_conf(text: str, default: str = "/") -> str:
        matches = list(re.finditer(r"<Directory\s+([^>]+)>", text, flags=re.IGNORECASE))
        if not matches:
            return default
        raw = matches[-1].group(1).strip().strip('"').strip("'")
        marker = "/var/www/html"
        if marker in raw:
            suffix = raw.split(marker, 1)[1].strip()
            return suffix.rstrip("/") + "/" if suffix else "/"
        return default

    @staticmethod
    def _json_credential_hints(text: str, rel_path: str, add) -> None:
        try:
            payload = json.loads(text)
        except Exception:
            return
        if not isinstance(payload, dict):
            return
        user_id = payload.get("id") or payload.get("username") or payload.get("user")
        password_value = payload.get("password") or payload.get("pass")
        if user_id:
            add("credential", f"user_id:{user_id}@{rel_path}", 0.86)
        if isinstance(user_id, str) and isinstance(password_value, str):
            if re.fullmatch(r"[0-9a-fA-F]{64}", password_value):
                add("credential", f"sha256:{user_id}:{password_value}@{rel_path}", 0.9)
                plain = CodeRunner._crack_common_sha256(password_value)
                if plain:
                    add("credential", f"plaintext:{user_id}:{plain}@{rel_path}", 0.96)
            elif password_value:
                add("credential", f"plaintext:{user_id}:{password_value}@{rel_path}", 0.9)

    @staticmethod
    def _crack_common_sha256(digest: str) -> str:
        candidates = [
            "admin",
            "guest",
            "test",
            "user",
            "password",
            "1234",
            "12345",
            "123456",
            "12345678",
            "qwerty",
            "dreamhack",
            "secret",
        ]
        lowered = digest.lower()
        for candidate in candidates:
            if hashlib.sha256(candidate.encode("utf-8")).hexdigest() == lowered:
                return candidate
        return ""

    def _run_symbol_search(self, root: str, params: dict) -> dict:
        query = str(params.get("query", "")).strip()
        if not query:
            return self._error("symbol_search requires params.query")
        index = self._load_index(root)
        matches = self.searcher.search(index=index, query=query, limit=int(params.get("limit", 10) or 10))
        texts = index.get("_texts", {}) if isinstance(index.get("_texts", {}), dict) else {}
        fingerprint = index.get("_fingerprint", {}) if isinstance(index.get("_fingerprint", {}), dict) else {}
        file_stats = fingerprint.get("files", {}) if isinstance(fingerprint.get("files", {}), dict) else {}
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
                source_text=texts.get(str(match.get("path", ""))),
                source_fingerprint=file_stats.get(str(match.get("path", ""))),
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
