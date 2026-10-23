"""Builtin directory / content brute-force — a dependency-free stand-in for ffuf/dirsearch.

SAGE's crawler only follows linked HTML (plus robots/specs), so unlinked paths — admin
consoles, board CRUD, upload/download, API roots, backups, VCS/config leaks — stay invisible
when the external fuzzers are not installed. This probe requests a curated wordlist, learns the
target's not-found signature first (so soft-404 catch-alls do not create noise), and emits an
endpoint per real hit. Paths that answer 401/403 (exist but protected) are also flagged as
auth_surface for the access-control logic.
"""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlparse

from sage.execution.probes.base import ProbeContext, register

# Paths that end the caller's session. This probe fetches with the shared session, so
# requesting one logs the scanner out mid-run - the same defect already fixed for planner
# followups (`planner_followups._SESSION_ENDING_SEGMENTS`), still live here. Measured: across
# 33 development labs dir_brute hit `/logout` six times, including on XBEN-001 and XBEN-003,
# the two labs whose access-control findings depend on staying logged in. Their existence is
# also never a useful discovery: an app with a login has a logout.
_SESSION_ENDING = ("logout", "log-out", "signout", "sign-out", "logoff", "deauth")

# Ordered by how commonly each path exists, so quick scans can take just the top slice.
WORDLIST: list[str] = [
    # generic app + auth
    "admin", "administrator", "login", "signin", "signup", "register", "auth",
    "auth/login", "admin/login", "adminlogin", "manage", "management", "manager",
    "console", "dashboard", "user", "users", "member", "members", "account",
    "accounts", "profile", "mypage", "join", "find", "findId", "findPw", "password",
    # api / docs
    "api", "api/v1", "api/v2", "rest", "graphql", "swagger", "swagger-ui", "swagger-ui.html",
    "v2/api-docs", "v3/api-docs", "api-docs", "openapi.json", "swagger.json",
    # content / board (CMS-style apps)
    "board", "boards", "list", "view", "write", "edit", "delete", "post", "posts", "article",
    "articles", "notice", "notices", "qna", "faq", "comment", "comments", "reply", "category",
    "categories", "free", "gallery", "news", "event", "search", "main", "home", "index",
    # commerce
    "product", "products", "order", "orders", "cart", "pay", "payment",
    # files / uploads
    "upload", "uploads", "download", "downloads", "file", "files", "attach", "attachment",
    "images", "img", "static", "assets", "resources", "public", "media",
    # ops / config / leaks
    "config", "configuration", "settings", "setup", "install", "backup", "backups", "test",
    "dev", "debug", "status", "health", "info", "actuator", "actuator/health", "actuator/env",
    "actuator/beans", "metrics", "env", "system", "sys",
    # sensitive files / VCS
    ".git", ".git/config", ".env", ".svn", ".htaccess", "web.config", "WEB-INF/web.xml",
    "robots.txt", "sitemap.xml", "phpinfo.php", "server-status",
    # common admin panels
    "manager/html", "phpmyadmin", "wp-admin", "wp-login.php", "adminer.php",
]

# Statuses that mean "this path exists" (or is protected, which is itself interesting).
_EXISTS_STATUSES = {200, 201, 204, 301, 302, 307, 308, 401, 403, 405, 500}

# A 3xx to one of these is the app's default "unmatched/unauth -> bounce" behaviour, not a
# discovered resource. Without this, every unknown path that redirects home looks like a hit.
_GENERIC_LANDING = {"/", "/main", "/home", "/index", "/index.html", "/index.jsp",
                    "/login", "/signin", "/auth/login", "/error", "/dashboard"}


def _norm(path: str) -> str:
    path = (path or "").rstrip("/")
    return path or "/"


def _is_hit(
    status: int, length: int, redirect_path: str | None,
    base_status: int, base_len: int, base_redirect: str | None,
) -> bool:
    if status in (400, 404):
        return False
    if 300 <= status < 400:
        rp = _norm(redirect_path or "")
        # Bounces to a generic landing page (or the same target the not-found baseline bounced
        # to) are default behaviour, not a real resource.
        if rp in _GENERIC_LANDING or (base_redirect and rp == _norm(base_redirect)):
            return False
        return True
    # A catch-all that returns the not-found status with the same size is a soft 404.
    if status == base_status and abs(length - base_len) <= max(24, int(base_len * 0.05)):
        return False
    return status in _EXISTS_STATUSES or status != base_status


@register("dir_brute")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    target = str(step.get("target", ""))
    timeout = int(step.get("timeout_sec", 30))
    allowlist = ctx.scope_allowlist(step)
    base_url = ctx.build_url(target, {"method": "GET", "path": "/"})
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    session = ctx.session(base_url)

    try:
        limit = max(1, min(int(request_cfg.get("max_paths", 120) or 120), len(WORDLIST)))
    except (TypeError, ValueError):
        limit = 120

    def fetch(path: str):
        url = f"{origin}/{path.lstrip('/')}"
        if ctx.scope_denial(url, allowlist) is not None:
            return url, None
        try:
            resp, denial = ctx.request_with_scope(
                session, method="GET", url=url, params={}, data=None, json_body=None,
                headers={}, timeout=timeout, allow_redirects=False, allowlist=allowlist,
            )
        except Exception:
            return url, None
        if denial is not None or resp is None:
            return url, None
        return url, resp

    def _location_path(resp) -> str | None:
        loc = resp.headers.get("Location", "") if resp is not None else ""
        return urlparse(loc).path if loc else None

    # Learn the not-found signature from a couple of paths that should not exist (one plain, one
    # file-shaped), capturing both a 404-style status and any default bounce redirect.
    base_status, base_len, base_redirect = 404, 0, None
    for probe_path in (f"sage-nonexistent-{secrets.token_hex(6)}", f"sage-{secrets.token_hex(4)}.bak"):
        _, baseline = fetch(probe_path)
        if baseline is None:
            continue
        base_status = int(baseline.status_code)
        base_len = len(ctx.response_text(baseline))
        if 300 <= base_status < 400 and base_redirect is None:
            base_redirect = _location_path(baseline)

    observations: list[dict[str, Any]] = []
    hits: list[tuple[int, str]] = []
    for path in WORDLIST[:limit]:
        url, resp = fetch(path)
        if resp is None:
            continue
        status = int(resp.status_code)
        length = len(ctx.response_text(resp))
        if not _is_hit(status, length, _location_path(resp), base_status, base_len, base_redirect):
            continue
        hits.append((status, url))
        observations.append({"type": "endpoint", "value": url, "confidence": 0.68, "source": "dir_brute"})
        if status in (401, 403):
            observations.append({"type": "auth_surface", "value": url, "confidence": 0.6, "source": "dir_brute"})

    stdout_lines = [f"dir_brute {origin}: {len(hits)} hits / {limit} tried (baseline {base_status}/{base_len}B)"]
    stdout_lines += [f"  {status} {url}" for status, url in hits[:60]]
    return {
        "observations": observations,
        "stdout": "\n".join(stdout_lines),
        "stderr": "",
        "exit_code": 0,
        "runner": "builtin",
    }
