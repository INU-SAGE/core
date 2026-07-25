from __future__ import annotations

import concurrent.futures
import os
from pathlib import Path
import threading
import time

from sage.codeintel.indexer import RepositoryIndexer
from sage.codeintel.retriever import CodeSnippetRetriever
from sage.execution.code_runner import CodeRunner


def test_indexer_prunes_dependencies_and_skips_large_or_binary_sources(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("def login_user():\n    return True\n", encoding="utf-8")
    (repo / "server.conf").write_text("DAV On\n", encoding="utf-8")
    (repo / "binary.py").write_bytes(b"def hidden():\x00\x01\x02")
    (repo / "large.py").write_text("x" * 129, encoding="utf-8")
    dependency = repo / "node_modules" / "package"
    dependency.mkdir(parents=True)
    (dependency / "ignored.js").write_text("function ignored() {}\n", encoding="utf-8")
    virtualenv = repo / ".venv"
    virtualenv.mkdir()
    (virtualenv / "ignored.py").write_text("def ignored(): pass\n", encoding="utf-8")

    index = RepositoryIndexer(max_file_size_bytes=128).index(str(repo))

    indexed_paths = {item["path"] for item in index["files"]}
    assert indexed_paths == {"app.py"}
    assert "server.conf" in index["_texts"]
    assert "binary.py" not in index["_texts"]
    assert "large.py" not in index["_texts"]
    assert all("node_modules" not in path and ".venv" not in path for path in index["_texts"])


def test_symbol_lines_point_to_the_identifier_line(tmp_path: Path):
    source = (
        "# prelude\n"
        "\n"
        "class Service:\n"
        "    pass\n"
        "\n"
        "\n"
        "def authenticate_user():\n"
        "    return True\n"
    )
    (tmp_path / "app.py").write_text(source, encoding="utf-8")

    index = RepositoryIndexer().index(str(tmp_path))
    lines = {(item["kind"], item["name"]): item["line"] for item in index["symbols"]}

    assert lines[("class", "Service")] == 3
    assert lines[("function", "authenticate_user")] == 7


class _CountingIndexer(RepositoryIndexer):
    def __init__(self):
        super().__init__()
        self.calls = 0
        self._calls_lock = threading.Lock()

    def index(self, root: str) -> dict:
        with self._calls_lock:
            self.calls += 1
        time.sleep(0.03)
        return super().index(root)


def test_code_runner_single_flights_and_invalidates_changed_repo(tmp_path: Path):
    source = tmp_path / "app.py"
    source.write_text("def login_user():\n    return True\n", encoding="utf-8")
    indexer = _CountingIndexer()
    runner = CodeRunner(indexer=indexer)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        indexes = list(executor.map(lambda _: runner._load_index(str(tmp_path)), range(8)))

    assert indexer.calls == 1
    assert len({id(index) for index in indexes}) == 1

    previous_stat = source.stat()
    source.write_text(
        "def login_user():\n    return True\n\ndef admin_session():\n    return False\n",
        encoding="utf-8",
    )
    os.utime(source, ns=(previous_stat.st_atime_ns, previous_stat.st_mtime_ns + 1_000_000))

    refreshed = runner._load_index(str(tmp_path))

    assert indexer.calls == 2
    assert any(item["name"] == "admin_session" for item in refreshed["symbols"])


def test_source_hints_reuse_index_text_without_rglob(tmp_path: Path, monkeypatch):
    (tmp_path / "app.js").write_text("target.innerHTML = location.hash;\n", encoding="utf-8")

    def fail_rglob(*args, **kwargs):
        raise AssertionError("source hints must not traverse the repository a second time")

    monkeypatch.setattr(Path, "rglob", fail_rglob)
    runner = CodeRunner()
    result = runner.run(
        {"tool": "repo_index", "target": str(tmp_path), "params": {}},
        {"runners": {"builtin_code": {"kind": "repo_index"}}},
    )

    assert result["exit_code"] == 0
    assert any(":dom_xss:innerHTML:" in str(item.get("value", "")) for item in result["observations"])
    assert "_texts" not in runner._cache[str(tmp_path.resolve())]


def test_snippet_retriever_reads_a_file_once_and_invalidates(tmp_path: Path, monkeypatch):
    source = tmp_path / "app.py"
    source.write_text("one\ntwo\nthree\n", encoding="utf-8")
    retriever = CodeSnippetRetriever()
    original_read_text = Path.read_text
    reads = 0

    def counted_read_text(path: Path, *args, **kwargs):
        nonlocal reads
        reads += 1
        return original_read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", counted_read_text)
    first = retriever.snippet(str(tmp_path), "app.py", line=2, context=1)
    second = retriever.snippet(str(tmp_path), "app.py", line=3, context=1)

    assert reads == 1
    assert "2: two" in first
    assert "3: three" in second

    source.write_text("one\nchanged\nthree\nfour\n", encoding="utf-8")
    refreshed = retriever.snippet(str(tmp_path), "app.py", line=2, context=0)

    assert reads == 2
    assert refreshed == "2: changed"


def test_snippet_retriever_accepts_indexed_source_without_disk_read(tmp_path: Path, monkeypatch):
    source = tmp_path / "app.py"
    source.write_text("one\ntwo\n", encoding="utf-8")
    file_stat = source.stat()

    def fail_read_text(*args, **kwargs):
        raise AssertionError("indexed source should avoid a second file read")

    monkeypatch.setattr(Path, "read_text", fail_read_text)
    snippet = CodeSnippetRetriever().snippet(
        str(tmp_path),
        "app.py",
        line=2,
        context=0,
        source_text="one\ntwo\n",
        source_fingerprint=(file_stat.st_mtime_ns, file_stat.st_size),
    )

    assert snippet == "2: two"
