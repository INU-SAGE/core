"""Object-id enumeration probe: single-session IDOR, proven against the app's own listing.

``authz_probe`` needs two accounts to prove object-level authorization is missing. This probe
needs one, which is what a target usually gives you. It reads the ids the application disclosed
to the session from a listing page, then asks the object endpoint for an id it never disclosed,
with two control arms - anonymous, and a nonexistent id - so neither a public page nor an
endpoint that ignores its id can produce a finding. The scoring rules and their rationale live
in :mod:`sage.core.object_id_scorer`.

params: ``url`` (an object URL carrying an id), ``listing_url`` (the page that linked it),
``method``, ``max_candidates``.
"""

from __future__ import annotations

from typing import Any

import requests

from sage.core.diff_scorer import ResponseSnapshot
from sage.core import object_id_scorer
from sage.execution.probes.base import ProbeContext, register

_DEFAULT_MAX_CANDIDATES = 24
# Long enough that no real table holds it, and still numeric so a backend that casts the id
# before looking it up takes the same path it would for a real miss.
_ABSENT_ID = "999999997"
_ABSENT_ID_B = "999999993"


@register("object_id_probe")
def run(ctx: ProbeContext, step: dict, request_cfg: dict[str, Any]) -> dict:
    target = str(step.get("target", ""))
    method = str(request_cfg.get("method", "GET")).upper()
    url = ctx.build_url(target, request_cfg)
    listing_url = str(request_cfg.get("listing_url", "") or "")
    timeout = min(int(step.get("timeout_sec", 60)), 30)
    allowlist = ctx.scope_allowlist(step)
    stdout_lines = [f"object_id_probe {url} listing={listing_url or '-'}"]

    for candidate_url in (url, listing_url):
        if not candidate_url:
            continue
        denial = ctx.scope_denial(candidate_url, allowlist)
        if denial is not None:
            return denial

    slot = object_id_scorer.id_slot(url)
    if slot is None:
        return _skip(stdout_lines, "no numeric object id in the url")
    try:
        max_candidates = int(request_cfg.get("max_candidates", _DEFAULT_MAX_CANDIDATES))
    except (TypeError, ValueError):
        max_candidates = _DEFAULT_MAX_CANDIDATES
    max_candidates = max(1, min(max_candidates, 40))

    # The authenticated arms ride the runner's per-origin jar, which already holds whatever
    # session a successful form login established earlier in the run. The anonymous arm gets a
    # throwaway session *and* skips the runner's default identity, so it is genuinely anonymous.
    session = ctx.session(url)

    def fetch(request_url: str, *, anonymous: bool = False) -> ResponseSnapshot | None:
        def _send(active: requests.Session) -> ResponseSnapshot | None:
            response, denied = ctx.request_with_scope(
                active,
                method=method,
                url=request_url,
                params={},
                data=None,
                json_body=None,
                headers={},
                timeout=timeout,
                allow_redirects=True,
                allowlist=allowlist,
                apply_session_defaults=not anonymous,
            )
            if denied is not None or response is None:
                return None
            return ResponseSnapshot(
                status=response.status_code,
                body=ctx.response_text(response),
                headers=dict(response.headers),
            )

        try:
            if not anonymous:
                return _send(session)
            with requests.Session() as fresh:
                fresh.verify = session.verify
                return _send(fresh)
        except (requests.Timeout, requests.RequestException):
            return None

    own = fetch(url)
    if own is None or own.status != 200 or own.length == 0:
        return _skip(stdout_lines, f"object url is not a substantive 200 for this session: {own.status if own else 'no response'}")
    if object_id_scorer.looks_like_login_document(own.body):
        return _skip(stdout_lines, "session is not authenticated: the object url returns a login document")
    stdout_lines.append(f"own: {own.status} ({own.length}b)")

    disclosed = {str(slot.get("value", ""))}
    if listing_url:
        listing = fetch(listing_url)
        if listing is not None and listing.status == 200:
            if object_id_scorer.listing_is_paginated(listing.body):
                return _skip(stdout_lines, "listing is paginated: it does not enumerate this account's objects")
            disclosed = object_id_scorer.disclosed_ids(listing.body, url, slot)
            stdout_lines.append(f"listing: {listing.status} disclosed={sorted(disclosed)}")

    anonymous = fetch(url, anonymous=True)
    stdout_lines.append(
        f"anonymous: {anonymous.status if anonymous else 'no response'} "
        f"denied={object_id_scorer.is_denied(anonymous)}"
    )
    if not object_id_scorer.is_denied(anonymous):
        return _skip(stdout_lines, "object is served anonymously: not an object-level authorization question")

    # Two fetches of a nonexistent id, so a nonce or timestamp in the template lands in the
    # baseline instead of being read as object content later.
    miss = fetch(object_id_scorer.with_id(url, slot, _ABSENT_ID))
    miss_again = fetch(object_id_scorer.with_id(url, slot, _ABSENT_ID_B))
    if miss is None or miss_again is None:
        return _skip(stdout_lines, "nonexistent-id control arm failed")
    baseline = object_id_scorer.content_words(miss.body) | object_id_scorer.content_words(miss_again.body)
    excluded = set(disclosed) | {_ABSENT_ID, _ABSENT_ID_B}
    own_content = object_id_scorer.object_content(own, baseline=baseline, excluded_ids=excluded)
    stdout_lines.append(
        f"miss: {miss.status} ({miss.length}b) similarity_to_own="
        f"{object_id_scorer.similarity(miss, own):.2f} own_object_words={len(own_content)}"
    )
    if not own_content:
        return _skip(
            stdout_lines,
            "endpoint ignores the id or renders no distinguishable object content: a nonexistent "
            "id returns everything our own object does",
        )

    candidates = object_id_scorer.mutation_candidates(disclosed, limit=max_candidates)
    stdout_lines.append(f"candidates: {len(candidates)}")
    for candidate in candidates:
        candidate_url = object_id_scorer.with_id(url, slot, candidate)
        snapshot = fetch(candidate_url)
        if snapshot is None or snapshot.status != 200 or snapshot.length == 0:
            continue
        content = object_id_scorer.object_content(
            snapshot, baseline=baseline, excluded_ids=excluded | {candidate}
        )
        if not content or content == own_content:
            continue
        # A second fetch keeps only the words that are actually this object's: anything that
        # moved between the two reads was volatile template content, not a stored object.
        repeat = fetch(candidate_url)
        if repeat is None:
            continue
        content &= object_id_scorer.object_content(
            repeat, baseline=baseline, excluded_ids=excluded | {candidate}
        )
        finding = object_id_scorer.object_id_signal(
            own=own,
            own_content=own_content,
            hit_content=content,
            miss=miss,
            hit=snapshot,
            anonymous=anonymous,
            hit_id=candidate,
            disclosed=disclosed,
            url=url,
        )
        if finding is None:
            continue
        stdout_lines.append(f"hit: id={candidate} {snapshot.status} ({snapshot.length}b) object_words={len(content)}")
        stdout_lines.append("findings: ['IDOR']")
        return {
            "observations": ctx.diff_findings_to_observations([finding]),
            "stdout": "\n".join(stdout_lines),
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
            "poc_evidence": {
                "request_url": candidate_url,
                "undisclosed_id": candidate,
                "disclosed_ids": sorted(disclosed),
                "finding_classes": ["IDOR"],
                "structural_proofs": [finding["proof"]],
            },
        }
    stdout_lines.append("findings: []")
    return {"observations": [], "stdout": "\n".join(stdout_lines), "stderr": "", "exit_code": 0, "runner": "builtin"}


def _skip(stdout_lines: list[str], reason: str) -> dict:
    stdout_lines.append(f"object_id probe skipped: {reason}")
    return {"observations": [], "stdout": "\n".join(stdout_lines), "stderr": "", "exit_code": 0, "runner": "builtin"}
