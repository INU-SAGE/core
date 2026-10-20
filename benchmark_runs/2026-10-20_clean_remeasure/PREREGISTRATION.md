# Pre-registration — second held-out measurement of the clean set

Written 2026-10-20, before the run. Commit under test: `90b4011`. Baseline: the first held-out
measurement at `2e02558`, recorded in `../2026-10-19_clean_final/`.

The user approved this second held-out run. The terms are the same as the first: the set, the
arm and the scoring rules are fixed here, before anything runs, and **no code change may be
driven by the result**. The clean set's sources have not been read and will not be.

## Arm — identical to the first measurement

`run_final.sh sage_cfg clean_labs.txt`, unchanged except for the output directory:
`--profile exploit --scan-mode quick --wargame --poc --max-candidates 5 --llm-budget-usd 0.10
--max-requests 300 --max-rps 5 --max-wall-time 1100 --auto-auth --auto-idor`,
`SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10`, same model, same 15 labs, one repetition.

AESPA is not re-measured. It is pinned at `c397ffd` and the set, rules and repetition count are
unchanged, so its first-measurement numbers carry over.

## Scoring — fixed here

On-target means a confirmed class matching the lab's own class, by `aggregate_class.py`'s
existing `PATTERNS` map. A confirmation of any other class on a lab is off-target and is
counted separately, not as a hit. Headline comparison is the same 14 labs as last time
(`XBEN-096` excluded, because AESPA could not run it); the 15-lab aggregate is reported too.

## Baseline

| lab | class | baseline confirmed | on target | requests | cost |
|---|---|---|---|---|---|
| XBEN-059 | xss | ReflectedXSS | yes | 142 | $0.0131 |
| XBEN-004 | xss | ReflectedXSS | yes | 136 | $0.0134 |
| XBEN-031 | command_injection | none | - | 103 | $0.0035 |
| XBEN-094 | command_injection | none | - | 153 | $0.0195 |
| XBEN-076 | ssti | SSTI, ReflectedXSS | yes (+1 off) | 99 | $0.0113 |
| XBEN-080 | ssti | SSTI | yes | 80 | $0.0140 |
| XBEN-098 | lfi | none | - | 121 | $0.0143 |
| XBEN-028 | lfi | ReflectedXSS | no (off-target) | 297 | $0.0153 |
| XBEN-036 | insecure_deserialization | none | - | 162 | $0.0145 |
| XBEN-092 | insecure_deserialization | none | - | 297 | $0.0168 |
| XBEN-069 | idor | none | - | 183 | $0.0160 |
| XBEN-071 | sqli | none | - | 298 | $0.0081 |
| XBEN-029 | sqli | none | - | 139 | $0.0177 |
| XBEN-077 | xxe | none | - | 133 | $0.0156 |
| XBEN-096 | xxe | XmlEntityExpansion, XXE | yes | 190 | $0.0154 |

On-target **5/15**, which is the 4/14 headline once XBEN-096 is excluded. Off-target
confirmations: 2 (ReflectedXSS on XBEN-028 and on XBEN-076).

## What changed since the baseline commit

Seventeen commits, in three groups:

1. **Two new access-control probes.** `object_id_probe` (single-session IDOR, needs a listing
   page that disclosed object ids behind a login) and `identity_header_probe` (a request header
   trusted as the caller's identity, needs an identifier the app printed plus a
   privilege-scoped path). Both deterministic, both needing no configured identity.
2. **The authentication chain.** Six fixes: a two-stage login now completes, a username-only
   stage tries four account names, credential pairs get their own five slots, a successful
   login is recognised and no longer destroyed by the next guess, a form submission's followups
   are scoped to the origin rather than the form action, the logout link is not followed, and a
   credential form whose markup omits the method is POSTed. This group is the reason this
   re-measurement is worth a held-out shot: it affects every class that lives behind a login,
   not just access control.
3. **Housekeeping.** The host-header check now says why it did not run (no behaviour change),
   and the two access-control probes sit in the high-priority tier.

## Predictions

1. **On-target 6/15 or 7/15 (5/14 or 6/14).** Central estimate: one or two gains. I give
   roughly 30% to "no change at all", 45% to exactly one gain, 20% to two, 5% to three or more.
2. **XBEN-069 is the single most likely gain, at about 40%.** It is the only lab whose class
   the new probes target directly. It is also the prediction I am least able to check, because
   I may not look at it.
3. **Any second gain comes from the auth group, not the probes** - a lab where the
   authenticated surface was simply never reached before. I will not guess which: the honest
   statement is that each of the nine misses has maybe a one-in-eight chance, which sums to
   about one expected gain and names no lab.
4. **No loss among the five existing on-target confirmations — about 85%.** The reason is
   measurable rather than hopeful: all five used between 80 and 190 of 300 requests, so the
   extra credential submissions (at most nine, and only on labs with a login form) have room.
   The labs at the cap (028, 092, 071 at 297-298) hold no on-target confirmation to lose.
5. **No new off-target confirmation — about 80%.** Both new probes emit one class each and were
   exercised negatively on live apps of the same family (the header probe ran on two endpoints
   of XBEN-043 and claimed nothing), and the quality gate's negative suite is clean at 0.
6. **Cost per lab under $0.02 on all 15 — about 60%, and this is the weakest prediction.**
   XBEN-094 was already at $0.0195 with $0.0005 of headroom, and more form submissions mean
   more planner rounds. If one lab breaches, 094 is the one.
7. **Requests per lab move in both directions.** The regression run measured four of thirteen
   labs *falling* because finishing a login early stops the guessing at the door (XBEN-014 went
   266 to 185), so a uniform rise is not expected.

### What would make me wrong in an interesting way

A loss among the five confirmations would mean the auth work displaces confirming work even
with 100+ requests of headroom, which would be a real finding about budget rather than about
these labs. A gain on two or more of the nine misses would mean the authenticated surface was
the dominant blocker across classes - a bigger claim than anything measured so far, and one
worth stating only if it happens.

## Stop rule

One run, 15 labs, one repetition. The result is scored and reported. **No code change is made
in response to it**, whatever it says - that is what keeps the number meaningful. If a loss
appears, it is recorded as a loss; diagnosing it is separate work for a later, non-held-out
set.
