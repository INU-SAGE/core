"""JS bundle API-route extraction: SPA backend routes + params become injection points."""

from __future__ import annotations

from sage.core.js_routes import extract_api_routes
from sage.core.planner_payloads import injection_points
from sage.core.planner_text import extract_endpoints

# Mimics a minified Angular bundle: template literals, concatenation, path/query params.
_BUNDLE = r"""
var host="http://x";
this.http.get(`${host}/rest/products/search?q=${term}`);
this.http.get(host+"/rest/basket/"+id+"/checkout");
this.http.get(`/rest/track-order/${orderId}`);
n.get("/api/Users");
r.post(`${h}/redirect?to=${u}`);
this.http.get(`/rest/user/security-question?email=${e}`);
"""


def test_extracts_spa_routes_with_query_params():
    obs = extract_api_routes(_BUNDLE, "http://x/")
    endpoints = set(extract_endpoints(obs))
    assert "http://x/rest/products/search?q=1" in endpoints  # the SQLi endpoint + q param
    assert "http://x/redirect?to=1" in endpoints             # open-redirect endpoint + to param
    assert "http://x/api/Users" in endpoints                 # bare CRUD endpoint


def test_path_and_template_params_are_concretized():
    obs = extract_api_routes(_BUNDLE, "http://x/")
    endpoints = set(extract_endpoints(obs))
    assert "http://x/rest/track-order/1" in endpoints  # backtick ${orderId} -> 1
    # string concatenation ("/rest/basket/"+id+"/checkout") splits the path across literals, so
    # only the base endpoint is recovered without evaluating JS — still a real discovered route.
    assert "http://x/rest/basket" in endpoints


def test_query_params_flow_into_injection_points():
    obs = extract_api_routes(_BUNDLE, "http://x/")
    points = injection_points(extract_endpoints(obs), obs, max_points=50)
    params = {(p["param"], p["location"]) for p in points}
    assert ("q", "query") in params       # /rest/products/search?q= -> injectable
    assert ("to", "query") in params      # /redirect?to= -> injectable
    assert ("email", "query") in params


def test_ignores_non_api_text():
    assert extract_api_routes("<html>nothing here /foo/bar</html>", "http://x/") == []
    assert extract_api_routes("/api", "http://x/") == []  # bare prefix, no second segment
