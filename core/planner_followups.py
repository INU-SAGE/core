"""Stateful step accumulation for web planner self-correction.

This module owns canonical deduplication, per-channel budgets, focus filtering, and
rendering of heuristic follow-up steps. Keeping these mechanics out of the decision
tree makes the planner's vulnerability-routing logic easier to audit without changing
the order in which steps are produced.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from sage.core import planner_payloads, planner_steps, planner_text, wargame, xxe_scorer
from sage.core.deterministic import validation_requests_for_endpoint


EndpointPriority = Callable[[str], tuple[int, int, str]]

# Common REST collection names that co-occur with each other in typical web-app APIs
# (e-commerce, account management). Purely a passive-discovery hint: GET only, no payload,
# no LLM - lets a bounded crawl reach a sibling resource (a basket/orders endpoint next to a
# discovered products/users one) it would otherwise only stumble into if a page happened to
# trigger it.
_SIBLING_RESOURCE_NAMES = (
    "basket", "baskets", "cart", "carts", "orders", "order",
    "feedback", "feedbacks", "reviews", "review", "addresses", "address", "users", "user",
)
# Single-word API roots that are infrastructure, not a resource collection - guessing
# siblings off of these would just be noise.
_NON_RESOURCE_API_ROOTS = frozenset({
    "docs", "doc", "swagger", "openapi", "health", "status", "version", "ping", "metrics", "admin",
})


_SESSION_ENDING_SEGMENTS = ("logout", "log-out", "signout", "sign-out", "logoff", "deauth")


def _is_session_ending(endpoint: str) -> bool:
    """A link whose purpose is to end the session the scan is working inside."""
    path = urlparse(str(endpoint or "")).path.lower()
    return any(segment in path for segment in _SESSION_ENDING_SEGMENTS)


@dataclass
class WebFollowupBuilder:
    tool: str
    exit_code: int
    host: str
    web_target: str
    profile: str
    scan_mode: str
    focus_path: str
    tags: set[str]
    observations: list[dict]
    observation_types: set[str]
    completed: set[str]
    pending: set[str]
    http_budget_limit: int
    kg_values_by_type: dict[str, list[str]]
    endpoint_priority: EndpointPriority
    burp_enabled: bool = False
    passive_only: bool = False

    def same_origin(self, value: str) -> bool:
        endpoint_host, _, _ = planner_text.normalize_targets(value)
        return endpoint_host == self.host

    def quick_focus(self, value: str) -> bool:
        if planner_payloads.is_probe_marker(value):
            return False
        if self.scan_mode != "quick" or self.focus_path == "/":
            return True
        candidate_path = urlparse(value).path.rstrip("/") or "/"
        return candidate_path == self.focus_path or candidate_path.startswith(self.focus_path + "/")

    def interesting_rank(self, endpoint: str) -> tuple[int, str]:
        priority, _, raw = self.endpoint_priority(endpoint)
        return (priority, raw)

    def js_call_specs(self) -> list[dict]:
        """Observed JS API call shapes, statically resolved ones first.

        A spec whose body was read out of the source is worth a request before one whose body
        depends on runtime state, because only the former reproduces the call the page makes.
        """
        specs: list[dict] = []
        seen: set[tuple[str, str, str]] = set()
        # A spec from this step's own observations describes what the page just fetched does,
        # so the path focus does not apply to it: following it is not the crawl wandering.
        # Recalled specs can come from any earlier page, so those stay focus-filtered.
        fresh = [
            str(item.get("value", ""))
            for item in self.observations
            if str(item.get("type", "")) == "js_call"
        ]
        recalled = self.kg_values_by_type.get("js_call", [])
        for raw, focus_filtered in [(value, False) for value in fresh] + [
            (value, True) for value in recalled
        ]:
            spec = planner_text.safe_json_structure(raw)
            if not isinstance(spec, dict):
                continue
            url = str(spec.get("url", "") or "")
            method = str(spec.get("method", "") or "").upper()
            if not url or not method or not self.same_origin(url):
                continue
            if focus_filtered and not (
                self.quick_focus(url)
                or self.quick_focus(str(spec.get("source_url", "") or ""))
            ):
                continue
            key = (method, planner_text.canonical_endpoint(url), str(spec.get("content_type", "") or ""))
            if key in seen:
                continue
            seen.add(key)
            specs.append(spec)
        rank = {"static_json": 0, "static_literal": 0, "dynamic": 1, "none": 2}
        specs.sort(key=lambda spec: rank.get(str(spec.get("body_source", "")), 3))
        return specs

    def js_call_followups(self, next_steps: list[dict], limit: int = 2) -> None:
        """Replay each observed JS API call with its own method, content type, and body.

        This is reproduction of the application's normal call, not payload generation: field
        *names* come from the source, their values from the shared benign baseline, and the
        step records which part was observed so a guessed value is never mistaken for one the
        page actually sends. Vulnerability testing happens afterwards, against the response
        this produces.
        """
        for spec in self.js_call_specs()[:limit]:
            url = str(spec.get("url", ""))
            method = str(spec.get("method", "GET")).upper()
            body_source = str(spec.get("body_source", "none"))
            request_payload: dict[str, Any] = {"method": method, "url": url}
            content_type = str(spec.get("content_type", "") or "")
            if content_type:
                request_payload["headers"] = {"Content-Type": content_type}
            fields = [str(field) for field in spec.get("body_fields", []) if str(field).strip()]
            if body_source == "static_json" and fields:
                request_payload["json"] = {
                    field: planner_payloads.baseline_value_for_field(field) for field in fields
                }
            elif body_source == "form_fields" and fields:
                request_payload["data"] = {
                    field: planner_payloads.baseline_value_for_field(field) for field in fields
                }
            elif body_source == "static_literal" and str(spec.get("body_template", "")):
                request_payload["data"] = str(spec.get("body_template", ""))
            elif method == "GET":
                # Nothing beyond the URL survived static resolution, so a GET replay would
                # duplicate the plain endpoint follow-up.
                continue
            request_payload["observed_call_shape"] = body_source
            self.push_http(next_steps, url, request_payload)

    def xml_entity_followups(self, next_steps: list[dict], limit: int = 2) -> None:
        """Schedule the entity probe on every surface that takes an XML body.

        XXE's only precondition is that the target parses XML, so delivery is a channel and
        never the trigger. Gating on "an XML body seen in a JS call" was the dev lab's own
        delivery mechanism frozen into a condition, and it left XML arriving through a plain
        form field or an upload unreachable.

        Three channels, in order of how much is already known:

        * an observed request whose body is an XML media type or is XML-shaped - the
          application posts this itself, so the probe can go straight to the oracles;
        * a form or body parameter, where the probe synthesises a document and first checks
          whether the endpoint answers XML differently from non-XML;
        * an upload field, where an XML media type file is sent through it.

        Media types come from the registry and the XML check looks at the body's shape, never
        at a field's name.
        """
        scheduled = 0

        def push_probe(url: str, payload: dict) -> bool:
            nonlocal scheduled
            if scheduled >= limit or not url or not self.same_origin(url):
                return False
            self.push(next_steps, "xxe_probe", url, {"url": url, **payload})
            scheduled += 1
            return True

        # Channel 1 - a request the application was observed to make.
        for spec in self.js_call_specs():
            body = str(spec.get("body_template", "") or "")
            if str(spec.get("body_source", "")) != "static_literal" or not body.strip():
                continue
            content_type = str(spec.get("content_type", "") or "")
            if not (xxe_scorer.is_xml_media_type(content_type) or xxe_scorer.looks_like_xml(body)):
                continue
            push_probe(str(spec.get("url", "")), {
                "method": str(spec.get("method", "POST")).upper(),
                "content_type": content_type or "application/xml",
                "xml_template": body,
            })

        # Channels 2 and 3 - a form that posts a body. The probe decides for itself whether an
        # XML parser is on the path, so no guess about the field's purpose is needed here.
        for raw in [
            str(item.get("value", ""))
            for item in self.observations
            if str(item.get("type", "")) == "form"
        ] + self.kg_values_by_type.get("form", []):
            form = planner_text.safe_json_structure(raw)
            if not isinstance(form, dict):
                continue
            if str(form.get("method", "GET")).upper() == "GET":
                continue
            action = str(form.get("action", "") or "")
            if not action or not self.quick_focus(action):
                continue
            fields = [str(name) for name in (form.get("fields") or []) if str(name).strip()]
            if any("password" in name.lower() for name in fields):
                continue
            uploads = [str(name) for name in (form.get("file_fields") or []) if str(name).strip()]
            if uploads:
                push_probe(action, {"method": "POST", "upload_field": uploads[0]})
                continue
            if fields:
                push_probe(action, {"method": "POST", "field": fields[0]})

    def endpoint_followups(self, next_steps: list[dict], endpoints: list[str], limit: int = 2) -> None:
        # An endpoint whose real call shape is known is entered by `js_call_followups` with the
        # right method and body. Spending budget on a GET of the same path first was how a
        # POST-only handler stayed unreached while its URL was "covered".
        shaped = {
            planner_text.canonical_endpoint(str(spec.get("url", "")))
            for spec in self.js_call_specs()
            if str(spec.get("method", "GET")).upper() != "GET"
        }
        same_origin = [
            endpoint
            for endpoint in endpoints
            if endpoint
            and self.same_origin(endpoint)
            and self.quick_focus(endpoint)
            and planner_text.canonical_endpoint(endpoint) not in shaped
        ]
        deduped: list[str] = []
        seen: set[str] = set()
        for endpoint in sorted(same_origin, key=self.interesting_rank):
            canonical = planner_text.canonical_endpoint(endpoint)
            if canonical in seen:
                continue
            seen.add(canonical)
            lowered = endpoint.lower()
            if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".css")):
                continue
            if _is_session_ending(endpoint):
                # Following this throws away the authenticated surface the run just reached,
                # and it outranked the surface itself: XBEN-001's login response listed
                # `/logout` and `/orders`, two followup slots were available, and `/logout`
                # took one of them. Nothing behind a login is reachable after it is spent.
                continue
            deduped.append(endpoint)
        for endpoint in deduped[:limit]:
            self.push_http(next_steps, endpoint, {"method": "GET", "url": endpoint})

    def sibling_resource_followups(self, next_steps: list[dict], endpoints: list[str]) -> None:
        """For a bare API-collection-root endpoint (``/api/{x}`` or ``/rest/{x}``, no further
        path segment, no query), also GET a small bounded set of common sibling resource names
        under the same prefix. Pure passive discovery - a plain GET with no injected payload -
        so unlike active-payload followups this needs neither an LLM nor active-probe budget,
        and stays on regardless of passive_only. This is how a fixed crawl reaches a sibling
        resource (a basket/orders endpoint next to a discovered products/users one) it would
        otherwise only stumble into if some page happened to trigger it.
        """
        seen_prefixes: set[str] = set()
        for endpoint in endpoints:
            if not endpoint or not self.same_origin(endpoint) or not self.quick_focus(endpoint):
                continue
            parsed = urlparse(endpoint)
            if parsed.query:
                continue
            segments = [segment for segment in parsed.path.split("/") if segment]
            if len(segments) != 2 or segments[0] not in ("api", "rest"):
                continue
            root = segments[1].lower()
            if root in _NON_RESOURCE_API_ROOTS or "." in root:
                continue
            prefix = f"{parsed.scheme}://{parsed.netloc}/{segments[0]}"
            if prefix in seen_prefixes:
                continue
            seen_prefixes.add(prefix)
            for name in _SIBLING_RESOURCE_NAMES:
                if name == root:
                    continue
                self.push_http(next_steps, endpoint, {"method": "GET", "url": f"{prefix}/{name}"})

    def endpoint_validation_followups(
        self,
        next_steps: list[dict],
        endpoints: list[str],
        forms: list[dict[str, Any]],
        limit: int = 2,
    ) -> None:
        if self.passive_only:
            # Every branch below crafts an active test payload (SQLi/SSTI/LFI/SSRF/command
            # injection, open-redirect, GraphQL introspection) baked directly into a plain
            # http_request/form_submit step - there is no passive variant of this method.
            return
        scheduled = 0
        for endpoint in sorted(endpoints, key=self.interesting_rank):
            if scheduled >= limit:
                break
            if not self.same_origin(endpoint) or not self.quick_focus(endpoint):
                continue
            lowered = endpoint.lower()
            request_payload: dict[str, Any] | None = None
            # Matched the whole URL before, so `/login?next=/graphql` took this branch and its
            # open-redirect test was replaced by a GraphQL probe the endpoint cannot answer -
            # note the login branch below already tries to exclude `next=` URLs. A GraphQL
            # endpoint is named by its path.
            if "graphql" in urlparse(endpoint).path.lower():
                request_payload = {
                    "method": "POST",
                    "url": endpoint,
                    "headers": {"Content-Type": "application/json"},
                    "json": {"query": "{ __schema { queryType { name } } }"},
                }
            elif any(token in lowered for token in ("login", "signin")) and "next=" not in lowered:
                request_payload = {
                    "method": "GET",
                    "url": endpoint,
                    "params": {"next": "https://example.com/sage-open-redirect"},
                }
            elif "sqli" in lowered:
                request_payload = {
                    "method": "GET",
                    "url": endpoint,
                    "params": {"q": "' OR '1'='1", "id": "1'"},
                }
            elif "ssti" in lowered:
                request_payload = {
                    "method": "GET",
                    "url": endpoint,
                    "params": {"name": "{{7*7}}", "q": "{{7*7}}"},
                }
            elif "lfi" in lowered:
                request_payload = {
                    "method": "GET",
                    "url": endpoint,
                    "params": {"file": "../../../../etc/passwd"},
                }
            elif "ssrf" in lowered:
                request_payload = {
                    "method": "GET",
                    "url": endpoint,
                    "params": {"url": "http://127.0.0.1:80"},
                }

            if request_payload is not None:
                self.push_http(next_steps, endpoint, request_payload)
                scheduled += 1
                continue

            if any(token in lowered for token in ("command", "cmd")):
                matched_form = next(
                    (
                        form
                        for form in forms
                        if planner_text.canonical_endpoint(str(form.get("action", "")))
                        == planner_text.canonical_endpoint(endpoint)
                        and "host"
                        in [str(field).lower() for field in form.get("fields", []) if isinstance(field, str)]
                    ),
                    None,
                )
                if matched_form is not None:
                    self.push_form(
                        next_steps,
                        endpoint,
                        {
                            "source_url": str(matched_form.get("source_url", endpoint)),
                            "action": endpoint,
                            "method": str(matched_form.get("method", "POST")).upper(),
                            "fields": {"host": "127.0.0.1"},
                        },
                    )
                    scheduled += 1
                continue

            if "api/docs" in lowered and ("wargame" in self.tags or self.profile == "exploit"):
                self.push_http(
                    next_steps,
                    endpoint,
                    {"method": "GET", "url": endpoint, "headers": {"X-User": "admin"}},
                )
                scheduled += 1
                continue

            for payload in validation_requests_for_endpoint(
                endpoint, self.web_target, profile=self.profile
            ):
                if scheduled >= limit:
                    break
                self.push_http(next_steps, endpoint, payload)
                scheduled += 1

    def source_directed_webdav_followups(self, next_steps: list[dict]) -> None:
        wargame.source_directed_webdav_followups(
            next_steps=next_steps,
            push_http=self.push_http,
            web_target=self.web_target,
            tags=self.tags,
            profile=self.profile,
            kg_values_by_type=self.kg_values_by_type,
        )

    def privileged_document_followups(self, next_steps: list[dict]) -> None:
        wargame.privileged_document_followups(
            next_steps=next_steps,
            push_http=self.push_http,
            observations=self.observations,
            web_target=self.web_target,
            tags=self.tags,
            profile=self.profile,
        )

    def push(self, next_steps: list[dict], tool_name: str, target: str, params: dict | None = None) -> None:
        if tool_name in self.completed or tool_name in self.pending:
            return
        rendered_step = planner_steps.render_step(tool_name, target, params)
        rendered_step["planner_source"] = "heuristic"
        rendered_step["planner_rationale"] = (
            f"follow-up after {self.tool} exit={self.exit_code} based on observations: "
            f"{sorted(self.observation_types)}"
        )
        next_steps.append(rendered_step)
        self.pending.add(tool_name)

    def _push_rendered_step(
        self,
        next_steps: list[dict],
        tool_name: str,
        target: str,
        signature_target: str,
        signature_payload: dict,
        request_payload_for_render: dict,
        renderer: Callable[..., dict],
        planner_source: str,
        planner_rationale: str,
    ) -> None:
        signature = json.dumps(
            {"tool": tool_name, "target": signature_target, "request": signature_payload},
            sort_keys=True,
            ensure_ascii=True,
        )
        pending_signature = f"{tool_name}:{signature}"
        if pending_signature in self.pending:
            return
        rendered_step = renderer(
            request_payload=request_payload_for_render,
            target=target,
            host_target=self.host,
            web_target=self.web_target,
        )
        rendered_step["planner_source"] = planner_source
        rendered_step["planner_rationale"] = planner_rationale
        rendered_signature = planner_steps.step_signature(rendered_step)
        if rendered_signature in self.completed or rendered_signature in self.pending:
            return
        next_steps.append(rendered_step)
        self.pending.add(pending_signature)
        self.pending.add(rendered_signature)

    def push_http(self, next_steps: list[dict], target: str, request_payload: dict) -> None:
        if not planner_steps.heuristic_budget_remaining(
            next_steps, {"http_request", "form_submit"}, limit=self.http_budget_limit
        ):
            return
        request_url = str(request_payload.get("url", "") or "")
        request_path = str(request_payload.get("path", "") or "")
        if not request_url and request_path:
            request_url = urljoin(target.rstrip("/") + "/", request_path.lstrip("/"))
        request_url = request_url or target
        if not self.quick_focus(request_url):
            return
        signature_payload = dict(request_payload)
        if str(signature_payload.get("method", "GET")).upper() == "GET" and signature_payload.get("url"):
            signature_payload["url"] = planner_text.canonical_endpoint(
                str(signature_payload.get("url", ""))
            )
        self._push_rendered_step(
            next_steps,
            "http_request",
            target,
            planner_text.canonical_endpoint(target),
            signature_payload,
            request_payload,
            planner_steps.render_http_request_step,
            "heuristic",
            f"structured HTTP follow-up after {self.tool} exit={self.exit_code}",
        )

    def push_mcp(
        self,
        next_steps: list[dict],
        target: str,
        method_name: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        signature = json.dumps(
            {"tool": "mcp_probe", "target": target, "method": method_name, "params": params or {}},
            sort_keys=True,
            ensure_ascii=True,
        )
        pending_signature = f"mcp_probe:{signature}"
        if pending_signature in self.pending:
            return
        rendered_step = planner_steps.render_mcp_probe_step(
            target=target, method=method_name, params=params
        )
        rendered_step["planner_source"] = "heuristic"
        rendered_step["planner_rationale"] = (
            f"MCP follow-up after {self.tool} exit={self.exit_code}"
        )
        next_steps.append(rendered_step)
        self.pending.add(pending_signature)

    def push_burp(self, next_steps: list[dict], target: str, request_payload: dict[str, Any]) -> None:
        if not self.burp_enabled:
            return
        rendered_step = planner_steps.render_burp_http_request_step(
            request_payload=request_payload,
            target=target,
            host_target=self.host,
            web_target=self.web_target,
        )
        rendered_step["planner_source"] = "heuristic_validation"
        rendered_step["planner_rationale"] = (
            "bounded Burp MCP replay for an interesting HTTP candidate"
        )
        rendered_signature = planner_steps.step_signature(rendered_step)
        if rendered_signature in self.completed or rendered_signature in self.pending:
            return
        next_steps.append(rendered_step)
        self.pending.add(rendered_signature)

    def extract_mcp_call_candidates(self) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        for item in self.observations:
            if str(item.get("type", "")) != "service":
                continue
            value = str(item.get("value", ""))
            prefix = "tool_call_candidate:"
            if not value.startswith(prefix):
                continue
            parsed = planner_text.safe_json_structure(value[len(prefix) :])
            if isinstance(parsed, dict):
                candidates.append(parsed)
        return candidates

    def push_form(self, next_steps: list[dict], target: str, request_payload: dict) -> None:
        if not planner_steps.heuristic_budget_remaining(
            next_steps, {"http_request", "form_submit"}, limit=self.http_budget_limit
        ):
            return
        action_url = str(request_payload.get("action", "") or target)
        if not self.quick_focus(action_url):
            return
        self._push_rendered_step(
            next_steps,
            "form_submit",
            target,
            target,
            request_payload,
            request_payload,
            planner_steps.render_form_submit_step,
            "heuristic",
            f"form re-submission follow-up after {self.tool} exit={self.exit_code}",
        )

    def push_browser(self, next_steps: list[dict], target: str, request_payload: dict) -> None:
        if not planner_steps.heuristic_budget_remaining(next_steps, {"browser_visit"}, limit=1):
            return
        browser_url = str(request_payload.get("url", "") or target)
        if not self.quick_focus(browser_url):
            return
        browser_request = {"url": browser_url}
        if request_payload.get("capture_safe_forms"):
            browser_request["capture_safe_forms"] = True
        signature_payload = {
            **browser_request,
            "url": planner_text.canonical_endpoint(browser_url),
        }
        self._push_rendered_step(
            next_steps,
            "browser_visit",
            target,
            planner_text.canonical_endpoint(target),
            signature_payload,
            browser_request,
            planner_steps.render_browser_visit_step,
            "heuristic",
            f"browser rendering follow-up after {self.tool} exit={self.exit_code}",
        )
