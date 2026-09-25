"""FastAPI application for the SAGE dashboard.

The API is an operator tool: it reads the local artifact store and can start scans.
It binds to loopback by default and never serves a path built from client text —
see ``ArtifactStore`` for how target and run names are resolved.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from ui.server.artifacts import ArtifactNotFound, ArtifactStore
from ui.server.report_ko import localize as localize_report
from ui.server.report_ko import localize_verification
from ui.server.scans import ScanOptions, ScanRequestError, ScanSupervisor

PROJECT_ROOT = Path(__file__).resolve().parents[2]
WEB_DIST = PROJECT_ROOT / "ui" / "web" / "dist"


def _dev_origins() -> list[str]:
    raw = os.environ.get("SAGE_UI_DEV_ORIGINS", "http://127.0.0.1:5173,http://localhost:5173")
    return [item.strip() for item in raw.split(",") if item.strip()]


def create_app(root: Path | None = None) -> FastAPI:
    project_root = Path(root or PROJECT_ROOT).resolve()
    store = ArtifactStore(project_root)
    supervisor = ScanSupervisor(project_root)

    app = FastAPI(title="SAGE Dashboard", version="0.1.0", docs_url="/api/docs")
    app.state.store = store
    app.state.supervisor = supervisor

    # The Vite dev server runs on a different port; production serves the built SPA
    # from this same origin and needs no CORS entry.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_dev_origins(),
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type"],
    )

    def _not_found(exc: ArtifactNotFound) -> HTTPException:
        return HTTPException(status_code=404, detail=str(exc))

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "root": str(project_root), "targets": len(store.list_targets())}

    # -- artifact browsing -------------------------------------------------

    @app.get("/api/targets")
    def list_targets(
        q: str = Query("", description="case-insensitive substring filter"),
        limit: int = Query(50, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> dict[str, Any]:
        targets = store.list_targets()
        needle = q.strip().lower()
        if needle:
            targets = [item for item in targets if needle in item.target.lower()]
        window = [store.enrich_target(item) for item in targets[offset : offset + limit]]
        return {
            "total": len(targets),
            "limit": limit,
            "offset": offset,
            "items": [
                {
                    "target": item.target,
                    "url": item.url,
                    "run_count": item.run_count,
                    "modified_at": item.modified_at,
                    "latest_run": item.latest_run,
                    "finding_verdict": item.finding_verdict,
                    "proof": item.proof,
                }
                for item in window
            ],
        }

    @app.get("/api/runs")
    def list_runs(target: str = Query(..., description="artifact target directory name")) -> dict[str, Any]:
        try:
            runs = store.list_runs(target)
        except ArtifactNotFound as exc:
            raise _not_found(exc) from exc
        return {"target": target, "items": [vars(item) for item in runs]}

    @app.get("/api/run")
    def run_detail(
        target: str = Query(...),
        run: str = Query(...),
        lang: str = Query("ko", pattern="^(ko|en)$", description="ko renders rule-written prose in Korean"),
    ) -> dict[str, Any]:
        try:
            summary = store.run_summary(target, run)
            documents: dict[str, Any] = {}
            for name in ("candidates", "verification", "metrics", "llm_usage"):
                try:
                    documents[name] = store.document(target, run, name)
                except ArtifactNotFound:
                    documents[name] = None
            findings = store.list_findings(target, run)
        except ArtifactNotFound as exc:
            raise _not_found(exc) from exc
        if lang == "ko":
            documents["verification"] = localize_verification(documents["verification"])
        return {"summary": vars(summary), "documents": documents, "findings": findings}

    @app.get("/api/run/document")
    def run_document(target: str = Query(...), run: str = Query(...), name: str = Query(...)) -> Any:
        try:
            return store.document(target, run, name)
        except ArtifactNotFound as exc:
            raise _not_found(exc) from exc

    @app.get("/api/run/text", response_class=PlainTextResponse)
    def run_text(
        target: str = Query(...),
        run: str = Query(...),
        name: str = Query(...),
        lang: str = Query("ko", pattern="^(ko|en)$", description="ko renders the stored report in Korean"),
    ) -> str:
        """Return a stored text artifact.

        Reports are written in English at scan time. `lang=ko` renders the stored
        file in Korean without touching it; `lang=en` returns it verbatim.
        """
        try:
            text = store.text(target, run, name)
        except ArtifactNotFound as exc:
            raise _not_found(exc) from exc
        return localize_report(text) if lang == "ko" else text

    @app.get("/api/run/findings")
    def run_findings(target: str = Query(...), run: str = Query(...)) -> dict[str, Any]:
        try:
            return {"items": store.list_findings(target, run)}
        except ArtifactNotFound as exc:
            raise _not_found(exc) from exc

    @app.get("/api/run/evidence")
    def run_evidence(
        target: str = Query(...),
        run: str = Query(...),
        finding_id: str = Query(...),
        filename: str = Query(...),
    ) -> Any:
        try:
            return store.evidence(target, run, finding_id, filename)
        except ArtifactNotFound as exc:
            raise _not_found(exc) from exc

    # -- scan control ------------------------------------------------------

    @app.get("/api/scans")
    def list_scans() -> dict[str, Any]:
        return {"items": supervisor.list_scans()}

    @app.post("/api/scans", status_code=201)
    def start_scan(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        try:
            options = ScanOptions.parse(payload)
            scan = supervisor.start(options)
        except ScanRequestError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return scan.to_dict()

    @app.get("/api/scans/{scan_id}")
    def scan_detail(scan_id: str) -> dict[str, Any]:
        try:
            return supervisor.get(scan_id).to_dict()
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/scans/{scan_id}/log")
    def scan_log(scan_id: str, offset: int = Query(0, ge=0)) -> dict[str, Any]:
        try:
            scan = supervisor.get(scan_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        lines, next_offset = scan.log_lines(offset)
        return {"lines": lines, "offset": next_offset, "status": scan.status}

    @app.get("/api/scans/{scan_id}/stream")
    def scan_stream(scan_id: str) -> StreamingResponse:
        try:
            supervisor.get(scan_id)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return StreamingResponse(
            supervisor.stream(scan_id),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.delete("/api/scans/{scan_id}")
    def stop_scan(scan_id: str) -> dict[str, Any]:
        try:
            return supervisor.stop(scan_id).to_dict()
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    # -- built SPA ---------------------------------------------------------

    if WEB_DIST.is_dir():
        # Built asset filenames carry a content hash, so they can be cached forever;
        # a rebuild produces new names. index.html must NOT be cached, or a browser
        # keeps loading the previous build's asset names after every rebuild and the
        # dashboard silently serves stale code.
        class _HashedAssets(StaticFiles):
            def is_not_modified(self, response_headers, request_headers) -> bool:  # type: ignore[override]
                response_headers["cache-control"] = "public, max-age=31536000, immutable"
                return super().is_not_modified(response_headers, request_headers)

            async def get_response(self, path: str, scope):  # type: ignore[override]
                response = await super().get_response(path, scope)
                response.headers["cache-control"] = "public, max-age=31536000, immutable"
                return response

        app.mount("/assets", _HashedAssets(directory=str(WEB_DIST / "assets")), name="assets")

        _NO_STORE = {"cache-control": "no-store, must-revalidate"}

        @app.get("/{path:path}", response_class=HTMLResponse)
        def spa(path: str) -> HTMLResponse:
            """Serve the SPA shell so client-side routes survive a page reload.

            API routes are declared above this catch-all and therefore still win; an
            unknown /api path must 404 rather than silently return HTML.
            """
            if path.startswith("api/"):
                raise HTTPException(status_code=404, detail="not found")
            candidate = WEB_DIST / path
            if path and candidate.is_file() and candidate.resolve().is_relative_to(WEB_DIST):
                return HTMLResponse(candidate.read_bytes(), media_type=None, headers=_NO_STORE)
            return HTMLResponse(
                (WEB_DIST / "index.html").read_text(encoding="utf-8"), headers=_NO_STORE
            )
    else:
        @app.get("/", response_class=HTMLResponse)
        def missing_build() -> str:
            return (
                "<h1>SAGE Dashboard</h1>"
                "<p>The web build is missing. Run <code>npm install &amp;&amp; npm run build</code> "
                "in <code>ui/web</code>, or use the Vite dev server on port 5173.</p>"
                "<p>API docs: <a href='/api/docs'>/api/docs</a></p>"
            )

    return app


app = create_app()
