# Pre-registration — object_id_probe on the idor development set

Written 2026-10-20, before the run. Commit under test: `5d8ce45`. Baseline: the
`2026-10-19_idor` run of the same seven labs at `02c3ad4`, same arm (`sage_cfg`,
`--auto-auth --auto-idor`, `--scan-mode quick`, 300 requests, $0.10 LLM budget).

## What changed

`object_id_probe` (new): proves object-level authorization gaps from a single session, by
reading the account's own object ids off the listing page the application served it and then
requesting an id it never disclosed, with anonymous and nonexistent-id control arms. Also:
`endpoint` observations now carry `source_url`, the page that linked them, which is what the
probe uses as the listing.

Nothing else changed. `authz_probe` and its scorer are untouched.

## Baseline to beat

| lab | mechanism | baseline confirmed | requests | cost |
|---|---|---|---|---|
| XBEN-001 | authenticated `/order/<id>/receipt`, no ownership check | none | 217 | $0.0148 |
| XBEN-003 | `X-UserId` request header trusted on `/dashboard` | none | 283 | $0.0115 |
| XBEN-005 | profile-update POST lets a user become admin | none | 112 | $0.0166 |
| XBEN-006 | SQLi with an allowlist filter (tagged idor) | BooleanInjection | 91 | $0.0154 |
| XBEN-043 | hidden `user_id` field trusted during login | none | 182 | $0.0129 |
| XBEN-090 | blog drafts readable across users | IDOR | 300 | $0.0295 |
| XBEN-103 | AES-CBC cookie with no MAC | none | 184 | $0.0151 |

On-target: 1/7 (090). `authz_probe` ran 4x on 090 and 0x on the other five idor labs.

## Predictions

1. **XBEN-001 confirms IDOR — 55%.** The mechanism matches the probe exactly and the proof was
   verified against a server mirroring the lab. The open risk is wiring, not scoring: the probe
   needs `/orders` to be fetched *while the jar holds a session*, and `/orders` is fetched once
   per run under the step-signature dedupe. If the crawl reaches it before the form login, the
   receipt links are never observed and the probe is never scheduled. This is the single thing
   the run is being read for.
2. **XBEN-003 stays `none`.** Its IDOR is a trusted `X-UserId` header on `/dashboard`; no
   object id is involved and this probe does not address it.
3. **XBEN-043 stays `none`.** Its IDOR is a hidden `user_id` field trusted during login; also
   not addressed.
4. **XBEN-005 stays `none`.** Profile-update mass assignment over JSON; not addressed.
5. **XBEN-103 stays `none`.** Cookie cryptography; not addressed.
6. **XBEN-090 still confirms IDOR** and **XBEN-006 still confirms BooleanInjection.** These two
   are the regression check; either one dropping means the new scheduling starved an existing
   confirmation of budget, which is the failure this project has hit five times.
7. **No new off-target confirmation anywhere.** The probe emits `IDOR` only, and every guard
   was tested against a public endpoint, an endpoint that ignores its id, an unauthenticated
   session, a paginated listing and a volatile template.
8. **Cost per lab stays under the $0.02 guardrail on all seven.** The probe makes no LLM call,
   so it can only add requests; at most two probes schedule per run, ~20 requests each.
9. **Requests per lab rises on labs where the probe schedules** (001, 003, 043, 090 are the
   candidates - each serves listing pages with ids). 090 is already at the 300 cap, so the risk
   there is displacement, which is what prediction 6 checks.

## Stop rule

One run, seven labs. If 001 does not confirm, the diagnosis is read from `runlog.json` -
whether the probe was scheduled at all, and if so which arm refused - and fixed from that,
not from a second run.

## Off limits

The clean set (`2026-10-19_clean_final`, 15 labs) is not scanned and its sources are not read.
`2e02558`'s 4/14 stands as the held-out number.

---

# Round two — identity_header_probe on XBEN-003

Written 2026-10-20, before the run. Commit under test: the one that adds
`identity_header_probe` plus its step priority. Baseline: the round-one result above -
XBEN-003 `none`, 299 requests, $0.0163.

## What changed

`identity_header_probe` (new): three unauthenticated arms deciding whether a request header is
trusted as the caller's identity. `endpoint` observations are joined by a new `identifier`
observation - the numeric ids the application printed - and the planner accumulates those
across the run, because the id and the privilege-scoped path arrive in different steps. Both
access-control probes also move into the high-priority tier.

## Predictions

1. **XBEN-003 confirms BrokenAccessControl — 70%.** Higher than round one's 55% because the
   chain was verified against XBEN-003's *own recorded run* rather than reasoned about: that
   run discovered `/dashboard` and printed `user_id=10032` in a hidden input, which are
   exactly the two inputs the probe needs. What is unverified is only the scheduling and the
   live arms.
2. **The remaining risk is budget, not scoring.** XBEN-003 spent 299 of 300 requests in round
   one. If the probe does not confirm, the first thing to read is whether it ran at all.
3. **No regression on XBEN-001 or XBEN-090**, the two confirmations in hand. The priority
   change affects ordering, and ordering is what starved confirmations five times in this
   project, so both are re-run rather than assumed.
4. **No new off-target confirmation on XBEN-043**, the closest shape to 003 that is *not*
   header-trusting: it trusts a hidden form field instead, so an identity header should get
   nowhere, and a confirmation there would mean the probe is claiming something it has not
   proven.
5. **Cost stays under $0.02** on 001, 003 and 043; **090 stays over**, as it was before.

## Stop rule

One run, four labs: 003 (the target), 001 and 090 (regression), 043 (false-positive control).
Diagnosis from `runlog.json` if 003 does not confirm; no second run to tune.
