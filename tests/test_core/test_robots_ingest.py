"""robots.txt / sitemap.xml ingestion surfaces operator-hidden paths as endpoints."""

from __future__ import annotations

from sage.core.robots_ingest import ingest_robots_text, ingest_sitemap_text
from sage.core.planner_text import extract_endpoints

_ROBOTS = """User-agent: *
Disallow: /mng/auth/login
Disallow: /mng/auth/admin/list
Disallow: /mng/auth/user/list
Disallow: /public/help   # a comment
Allow: /public
Disallow: /*.pdf$
Disallow:
Sitemap: https://t.example/sitemap.xml
"""


def test_robots_paths_become_endpoints():
    obs = ingest_robots_text(_ROBOTS, "https://t.example/robots.txt")
    endpoints = set(extract_endpoints(obs))
    assert "https://t.example/mng/auth/admin/list" in endpoints
    assert "https://t.example/mng/auth/user/list" in endpoints
    assert "https://t.example/public" in endpoints  # Allow entries too
    # wildcard-only and empty Disallow are skipped; root is never emitted
    assert "https://t.example/" not in endpoints


def test_sensitive_disallowed_paths_flagged_as_auth_surface():
    obs = ingest_robots_text(_ROBOTS, "https://t.example/robots.txt")
    auth = {o["value"] for o in obs if o["type"] == "auth_surface"}
    assert "https://t.example/mng/auth/admin/list" in auth
    assert "https://t.example/mng/auth/user/list" in auth
    # a non-sensitive disallowed path is an endpoint but not an auth surface
    assert "https://t.example/public/help" not in auth


def test_sitemap_directive_is_emitted():
    obs = ingest_robots_text(_ROBOTS, "https://t.example/robots.txt")
    assert any(o["value"] == "https://t.example/sitemap.xml" for o in obs)


def test_non_robots_body_ignored():
    assert ingest_robots_text("<html>not robots</html>", "https://t.example/x") == []


def test_sitemap_xml_locs_become_endpoints():
    xml = """<?xml version="1.0"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
      <url><loc>https://t.example/admin/panel</loc></url>
      <url><loc>https://t.example/products/1</loc></url>
    </urlset>"""
    obs = ingest_sitemap_text(xml, "https://t.example/sitemap.xml")
    endpoints = set(extract_endpoints(obs))
    assert "https://t.example/admin/panel" in endpoints
    assert "https://t.example/products/1" in endpoints
    # the admin loc is flagged for an access-control look
    assert any(o["type"] == "auth_surface" and "admin" in o["value"] for o in obs)


def test_non_sitemap_ignored():
    assert ingest_sitemap_text("just text", "https://t.example/x") == []
