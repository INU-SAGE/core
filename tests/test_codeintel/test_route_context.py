"""Created: 2026-09-10 10:00 KST; purpose: verify route extraction and endpoint ranking.
Inputs: source snippets. Outputs: assertions. Dependencies: runtime modules.
"""

from sage.codeintel.route_context import extract_route_context, rank_route_context


def test_extracts_and_ranks_express_route():
    routes = extract_route_context("routes/search.ts", "router.get('/rest/products/search', handler)")
    ranked = rank_route_context(routes, "/rest/products/search", "q")
    assert ranked[0]["file"] == "routes/search.ts"
    assert ranked[0]["method"] == "GET"
    assert ranked[0]["score"] == 1.0


def test_ranks_dynamic_route_against_full_url():
    routes = extract_route_context("users.ts", "app.get('/users/:id', handler)")
    ranked = rank_route_context(routes, "https://example.test/users/42?view=full")
    assert ranked[0]["score"] == 1.0
