from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
import threading


@dataclass
class CodeSnippetRetriever:
    max_cache_files: int = 128
    max_file_size_bytes: int = 512_000
    _line_cache: OrderedDict[tuple[str, int, int], tuple[str, ...]] = field(
        default_factory=OrderedDict,
        init=False,
        repr=False,
    )
    _lock: threading.RLock = field(default_factory=threading.RLock, init=False, repr=False)

    def snippet(
        self,
        repo_root: str,
        rel_path: str,
        line: int,
        context: int = 4,
        *,
        source_text: str | None = None,
        source_fingerprint: tuple[int, int] | None = None,
    ) -> str:
        path = (Path(repo_root) / rel_path).resolve()
        try:
            path.relative_to(Path(repo_root).resolve())
        except ValueError:
            return ""

        if source_fingerprint is None:
            try:
                file_stat = path.stat()
            except OSError:
                return ""
            source_fingerprint = (file_stat.st_mtime_ns, file_stat.st_size)
        if int(source_fingerprint[1]) > self.max_file_size_bytes:
            return ""

        cache_key = (str(path), int(source_fingerprint[0]), int(source_fingerprint[1]))
        lines = self._cached_lines(cache_key=cache_key, path=path, source_text=source_text)
        if lines is None:
            return ""

        line_number = max(1, int(line))
        start = max(1, line_number - context)
        end = min(len(lines), line_number + context)
        return "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1))

    def _cached_lines(
        self,
        *,
        cache_key: tuple[str, int, int],
        path: Path,
        source_text: str | None,
    ) -> tuple[str, ...] | None:
        with self._lock:
            cached = self._line_cache.get(cache_key)
            if cached is not None:
                self._line_cache.move_to_end(cache_key)
                return cached

            try:
                text = source_text if source_text is not None else path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return None
            lines = tuple(text.splitlines())

            # A changed file gets a new fingerprint; remove its superseded cache entry.
            path_text = str(path)
            stale_keys = [key for key in self._line_cache if key[0] == path_text and key != cache_key]
            for stale_key in stale_keys:
                self._line_cache.pop(stale_key, None)
            self._line_cache[cache_key] = lines
            self._line_cache.move_to_end(cache_key)
            while len(self._line_cache) > max(1, self.max_cache_files):
                self._line_cache.popitem(last=False)
            return lines
