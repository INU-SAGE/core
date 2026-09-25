"""Read-only access to the ``artifacts/`` run store.

Every path handed to this module arrives from an HTTP client, so directory names are
resolved by *exact match against a listing* rather than by joining user text onto a
base path. A joined path can be escaped with ``..`` or an absolute segment; an exact
match against ``iterdir()`` cannot.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

# Files a run directory may expose. Anything outside this set is never served, so a
# stray file dropped into a run directory cannot be read through the API.
RUN_DOCUMENTS = {
    "candidates": "candidates.json",
    "verification": "verification.json",
    "metrics": "metrics.json",
    "runlog": "runlog.json",
    "snapshot": "snapshot.json",
    "llm_usage": "llm_usage.json",
    "offline_focus": "offline_focus.json",
    "program_policy": "program_policy.json",
}
RUN_TEXTS = {
    "report_md": "report.md",
    "report_html": "report.html",
    "verification_md": "verification.md",
    "runlog_summary": "runlog.summary.md",
}

_MAX_TEXT_BYTES = 4_000_000


class ArtifactNotFound(LookupError):
    """A requested target, run, or document does not exist."""


@dataclass(frozen=True)
class RunSummary:
    target: str
    run: str
    modified_at: float
    url: str | None = None
    verdict: str = ""
    final_score: int | None = None
    finding_verdict: str = ""
    candidate_count: int = 0
    top_vuln_classes: list[str] = field(default_factory=list)
    http_requests: int | None = None
    total_run_ms: float | None = None


@dataclass(frozen=True)
class TargetSummary:
    target: str
    run_count: int
    modified_at: float
    latest_run: str | None
    # The directory name mangles "://", ":" and "/" all to "_", so it cannot be
    # turned back into a URL. The true target string is read from the run itself.
    url: str | None = None
    finding_verdict: str = ""
    proof: dict[str, int] = field(default_factory=dict)


def _load_json(path: Path) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None


class ArtifactStore:
    """Filesystem-backed view of ``<root>/artifacts``."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self.artifacts_dir = self.root / "artifacts"

    # -- resolution -------------------------------------------------------

    def _resolve_child(self, parent: Path, name: str, *, kind: str) -> Path:
        """Return ``parent/name`` only when ``name`` is literally a child directory.

        Target directory names legitimately contain ``?``, ``=``, and ``.`` (they are
        derived from URLs), so they cannot be validated by a character allowlist. An
        exact listing match is the check that actually holds.
        """
        if not name or "/" in name or "\\" in name or name in {".", ".."}:
            raise ArtifactNotFound(f"{kind} not found: {name}")
        if not parent.is_dir():
            raise ArtifactNotFound(f"{kind} not found: {name}")
        for child in parent.iterdir():
            if child.name == name and child.is_dir():
                return child
        raise ArtifactNotFound(f"{kind} not found: {name}")

    def target_dir(self, target: str) -> Path:
        return self._resolve_child(self.artifacts_dir, target, kind="target")

    def run_dir(self, target: str, run: str) -> Path:
        return self._resolve_child(self.target_dir(target), run, kind="run")

    # -- listing ----------------------------------------------------------

    def _run_names(self, target_path: Path) -> list[str]:
        names = [
            child.name
            for child in target_path.iterdir()
            if child.is_dir() and child.name.startswith("run-")
        ]
        return sorted(names, reverse=True)

    def list_targets(self) -> list[TargetSummary]:
        if not self.artifacts_dir.is_dir():
            return []
        summaries: list[TargetSummary] = []
        for child in self.artifacts_dir.iterdir():
            if not child.is_dir() or child.name == "handoff":
                continue
            runs = self._run_names(child)
            summaries.append(
                TargetSummary(
                    target=child.name,
                    run_count=len(runs),
                    modified_at=child.stat().st_mtime,
                    latest_run=runs[0] if runs else None,
                )
            )
        summaries.sort(key=lambda item: item.modified_at, reverse=True)
        return summaries

    def resolve_target_url(self, target: str, run: str | None) -> str | None:
        """Return the target URL exactly as the engine recorded it, or None.

        Tries the smallest file first: candidates.json is a few hundred bytes,
        while runlog.json can be tens of kilobytes.
        """
        if run is None:
            return None
        try:
            run_path = self.run_dir(target, run)
        except ArtifactNotFound:
            return None

        candidates = _load_json(run_path / "candidates.json")
        if isinstance(candidates, dict):
            for entry in candidates.get("candidates") or []:
                if isinstance(entry, dict):
                    url = str(entry.get("target") or entry.get("surface") or "").strip()
                    if url:
                        return url

        verification = _load_json(run_path / "verification.json")
        if isinstance(verification, dict):
            for entry in verification.get("confirmations") or []:
                if isinstance(entry, dict):
                    url = str(entry.get("surface") or "").strip()
                    if url:
                        return url

        runlog = _load_json(run_path / "runlog.json")
        if isinstance(runlog, list):
            for entry in runlog:
                if isinstance(entry, dict):
                    url = str(entry.get("target") or "").strip()
                    if url:
                        return url
        return None

    def enrich_target(self, summary: TargetSummary) -> TargetSummary:
        """Add the true URL and the latest run's proof outcome to one summary.

        Called only for the rows a request actually returns, so listing hundreds of
        targets stays a directory walk rather than hundreds of file reads.
        """
        if summary.latest_run is None:
            return summary
        url = self.resolve_target_url(summary.target, summary.latest_run)
        try:
            run = self.run_summary(summary.target, summary.latest_run)
        except ArtifactNotFound:
            return replace(summary, url=url)

        verification = _load_json(
            self.run_dir(summary.target, summary.latest_run) / "verification.json"
        )
        counts = {}
        if isinstance(verification, dict):
            raw = verification.get("confirmation_summary")
            if isinstance(raw, dict):
                counts = {
                    key: int(value)
                    for key, value in raw.items()
                    if isinstance(value, int) and key in {"confirmed", "likely", "suspected"}
                }
        return replace(summary, url=url, finding_verdict=run.finding_verdict, proof=counts)

    def list_runs(self, target: str) -> list[RunSummary]:
        target_path = self.target_dir(target)
        return [self.run_summary(target, name) for name in self._run_names(target_path)]

    def run_summary(self, target: str, run: str) -> RunSummary:
        run_path = self.run_dir(target, run)
        verification = _load_json(run_path / "verification.json") or {}
        candidates = _load_json(run_path / "candidates.json") or {}
        metrics = _load_json(run_path / "metrics.json") or {}

        entries = candidates.get("candidates") if isinstance(candidates, dict) else None
        entries = entries if isinstance(entries, list) else []
        classes: list[str] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            vuln_class = str(entry.get("vuln_class", "") or "").strip()
            if vuln_class and vuln_class not in classes:
                classes.append(vuln_class)

        url = ""
        for entry in entries:
            if isinstance(entry, dict):
                url = str(entry.get("target") or entry.get("surface") or "").strip()
                if url:
                    break
        if not url:
            for entry in verification.get("confirmations") or []:
                if isinstance(entry, dict):
                    url = str(entry.get("surface") or "").strip()
                    if url:
                        break

        score = verification.get("final_score")
        return RunSummary(
            target=target,
            run=run,
            url=url or None,
            modified_at=run_path.stat().st_mtime,
            verdict=str(verification.get("verdict", "") or ""),
            final_score=int(score) if isinstance(score, (int, float)) else None,
            finding_verdict=str(verification.get("finding_verdict", "") or ""),
            candidate_count=len(entries),
            top_vuln_classes=classes[:6],
            http_requests=metrics.get("http_requests") if isinstance(metrics.get("http_requests"), int) else None,
            total_run_ms=metrics.get("total_run_ms") if isinstance(metrics.get("total_run_ms"), (int, float)) else None,
        )

    # -- documents --------------------------------------------------------

    def document(self, target: str, run: str, name: str) -> Any:
        filename = RUN_DOCUMENTS.get(name)
        if filename is None:
            raise ArtifactNotFound(f"unknown document: {name}")
        path = self.run_dir(target, run) / filename
        if not path.is_file():
            raise ArtifactNotFound(f"document not found: {name}")
        payload = _load_json(path)
        if payload is None:
            raise ArtifactNotFound(f"document unreadable: {name}")
        return payload

    def text(self, target: str, run: str, name: str) -> str:
        filename = RUN_TEXTS.get(name)
        if filename is None:
            raise ArtifactNotFound(f"unknown text document: {name}")
        path = self.run_dir(target, run) / filename
        if not path.is_file():
            raise ArtifactNotFound(f"text document not found: {name}")
        try:
            return path.read_text(encoding="utf-8", errors="replace")[:_MAX_TEXT_BYTES]
        except OSError as exc:
            raise ArtifactNotFound(f"text document unreadable: {name}") from exc

    # -- findings ---------------------------------------------------------

    def list_findings(self, target: str, run: str) -> list[dict[str, Any]]:
        findings_dir = self.run_dir(target, run) / "findings"
        if not findings_dir.is_dir():
            return []
        found: list[dict[str, Any]] = []
        for child in sorted(findings_dir.iterdir(), key=lambda item: item.name):
            if not child.is_dir():
                continue
            candidate = _load_json(child / "candidate.json") or {}
            evidence_dir = child / "evidence"
            evidence_files = (
                sorted(item.name for item in evidence_dir.iterdir() if item.is_file())
                if evidence_dir.is_dir()
                else []
            )
            found.append(
                {
                    "finding_id": child.name,
                    "candidate": candidate,
                    "evidence_files": evidence_files,
                }
            )
        return found

    def evidence(self, target: str, run: str, finding_id: str, filename: str) -> Any:
        findings_dir = self.run_dir(target, run) / "findings"
        finding_dir = self._resolve_child(findings_dir, finding_id, kind="finding")
        evidence_dir = finding_dir / "evidence"
        if not evidence_dir.is_dir():
            raise ArtifactNotFound(f"evidence not found: {filename}")
        if "/" in filename or "\\" in filename or filename in {".", ".."}:
            raise ArtifactNotFound(f"evidence not found: {filename}")
        for item in evidence_dir.iterdir():
            if item.name == filename and item.is_file():
                payload = _load_json(item)
                if payload is None:
                    raise ArtifactNotFound(f"evidence unreadable: {filename}")
                return payload
        raise ArtifactNotFound(f"evidence not found: {filename}")
