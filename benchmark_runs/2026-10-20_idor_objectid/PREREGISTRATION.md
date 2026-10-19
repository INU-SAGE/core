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
