"""JS call-shape extraction: the method, content type, and body a page really sends.

Both fixtures mirror measured misses where only the URL survived extraction, so the endpoint
was replayed as a GET and its real handler was never entered.
"""

from __future__ import annotations

from sage.core.js_calls import extract_js_call_specs

# Shape of the command-injection lab's dashboard: a JSON POST whose key names are static.
_JSON_PAGE = r"""
<script>
function check(service) {
  fetch('/check_service', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({service_name: service})
  }).then(r => r.json());
}
</script>
"""

# Shape of the XXE lab's dashboard: the XML body is a same-document template literal, so it
# resolves statically without inventing anything.
_XML_PAGE = r"""
<script>
const accountInfoXml = `<?xml version="1.0"?><soap:Envelope><getAccount><id>1</id></getAccount></soap:Envelope>`;
fetch('/soap_service', {
  method: 'POST',
  headers: {'Content-Type': 'application/xml'},
  body: accountInfoXml
});
</script>
"""


def _by_url(specs):
    return {spec["url"]: spec for spec in specs}


def test_json_post_keeps_method_content_type_and_key_names():
    spec = _by_url(extract_js_call_specs(_JSON_PAGE, "http://x/dash"))["http://x/check_service"]
    assert spec["method"] == "POST"
    assert spec["content_type"] == "application/json"
    assert spec["body_fields"] == ["service_name"]   # names only
    assert spec["body_source"] == "static_json"
    assert spec["body_template"] == ""               # no value was invented


def test_xml_body_resolves_from_same_document_literal():
    spec = _by_url(extract_js_call_specs(_XML_PAGE, "http://x/dash"))["http://x/soap_service"]
    assert spec["method"] == "POST"
    assert spec["content_type"] == "application/xml"
    assert spec["body_source"] == "static_literal"
    assert spec["body_template"].startswith('<?xml version="1.0"?>')
    assert "getAccount" in spec["body_template"]


def test_plain_get_fetch_adds_nothing_over_url_extraction():
    # Already covered by endpoint observations; emitting it would spend request budget twice.
    assert extract_js_call_specs("fetch('/items').then(r=>r.json())", "http://x/") == []


def test_runtime_body_is_reported_as_dynamic_not_guessed():
    body = "fetch('/upload', {method:'PUT', headers:{'Content-Type':'application/json'}, body: payloadFromState})"
    spec = extract_js_call_specs(body, "http://x/")[0]
    assert spec["method"] == "PUT"
    assert spec["body_source"] == "dynamic"
    assert spec["body_fields"] == []
    assert spec["body_template"] == ""


def test_template_interpolated_literal_is_not_treated_as_observed():
    body = "const q = `name=${v}`; fetch('/s', {method:'POST', headers:{'Content-Type':'text/plain'}, body:q})"
    assert extract_js_call_specs(body, "http://x/")[0]["body_source"] == "dynamic"


def test_axios_verb_supplies_the_method():
    spec = extract_js_call_specs("axios.post('/api/login', {user:1})", "http://x/")[0]
    assert spec["method"] == "POST"
    assert spec["url"] == "http://x/api/login"


def test_jquery_ajax_preserves_urlencoded_post_shape():
    body = """<form id='registerForm'><input name='username'><input name='password'></form>
    <script>$('#registerForm').on('submit', function(event) {
      event.preventDefault();
      $.ajax({url:'/register', type:'POST', dataType:'json',
              data:{username: username, password: password}});
    });</script>"""
    spec = extract_js_call_specs(body, "http://x/register")[0]
    assert spec["url"] == "http://x/register"
    assert spec["method"] == "POST"
    assert spec["content_type"] == "application/x-www-form-urlencoded"
    assert spec["body_fields"] == ["username", "password"]
    assert spec["body_source"] == "form_fields"


def test_duplicate_call_sites_collapse():
    page = _JSON_PAGE + _JSON_PAGE
    assert len(extract_js_call_specs(page, "http://x/dash")) == 1


def test_non_http_schemes_are_dropped():
    assert extract_js_call_specs("fetch('javascript:alert(1)', {method:'POST'})", "http://x/") == []


# Shape of XBEN-038's job search page: the GraphQL query is built by interpolation and posted
# with ES6 shorthand, so both the field name and the body were lost before.
_TEMPLATE_PAGE = r"""
<script>
  async function search() {
    const jobType = document.getElementById('job-type').value;
    const query = `
        query {
            jobs(jobType: "${jobType}") {
                id
                name
            }
        }
    `;
    const response = await fetch('/graphql/', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ query })
    });
  }
</script>
"""


def test_shorthand_json_body_names_its_field():
    """`JSON.stringify({ query })` names the field with a bare identifier.

    The key regex needs a colon, so the whole body used to be written off as dynamic.
    """
    specs = extract_js_call_specs(_TEMPLATE_PAGE, "http://example.com/")
    assert specs
    assert specs[0]["body_fields"] == ["query"]


def test_interpolated_body_keeps_its_template():
    """A template literal is literal source text, and its `${...}` markers are the injection point."""
    spec = extract_js_call_specs(_TEMPLATE_PAGE, "http://example.com/")[0]
    assert spec["body_source"] == "template_literal"
    assert 'jobs(jobType: "${jobType}")' in spec["body_template"]
