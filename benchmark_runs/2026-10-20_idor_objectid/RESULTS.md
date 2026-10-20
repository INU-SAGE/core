# Results — object_id_probe on the idor development set

Pre-registration: `PREREGISTRATION.md`. Baseline: `../2026-10-19_idor` at `02c3ad4`.
Commit under test at the final run: `3f7fdb4`.

## Headline

XBEN-001 confirms IDOR, from a single session, with no LLM call in the confirming step.

```
object_id_probe http://127.0.0.1:55300/order/300123/receipt listing=.../orders
own: 200 (897b)
listing: 200 disclosed=['300123', '300214', '300327', '300481']
anonymous: 200 denied=True
miss: 200 (755b) similarity_to_own=0.91 own_object_words=17
candidates: 24
hit: id=300401 200 (795b) object_words=1
findings: ['IDOR']
```

The claim is the authorization gap, not the flag: order 300401 belongs to no account, the
application never listed it among this session's orders, anonymous access to the endpoint is
refused, and a nonexistent id returns something else. The one word that distinguishes the
foreign object happens to be the flag string, which is evidence that the content was never
disclosed to this account - it is not what is being asserted.

## What it took: five gates in front of a working probe

The probe and its scorer were right on the first run and confirmed nothing for five more,
because everything upstream of it was broken in a way nothing had needed before. Every one of
these was found by replaying the planner on the run's own recorded observations, not by
guessing.

| # | Gate | Effect |
|---|---|---|
| 1 | The form-scheduling block sat under `elif tool == "http_request"` | A login split across two pages can never complete: the password form is only ever revealed by a `form_submit`. 38 steps, two submissions of the username form, zero of the password form. |
| 2 | `form_payload_variants` had no account names without a password field | A username-only first stage got `admin` plus three injection payloads. `/password/test` was reached only when the LLM happened to plan it. |
| 3 | A shared `[:3]` cap over all variants | `admin/admin`, `user/user`, `guest/guest` kept; `test/test` - the pair the lab seeds - dropped. |
| 4 | One cookie jar per origin, and nothing knew a login had worked | The correct password was step 22 and `guest/guest` was step 23. It replaced the authenticated cookie and every later step ran logged out. |
| 5 | Quick mode scopes followups to the step's path; a `form_submit`'s target is the form action | The login response listed `/dashboard` and `/orders`; both were refused because the form posts to `/password/test`. With that fixed, the two slots went to `/dashboard` and `/logout` - and `/logout` throws away the surface the login just reached. |

Plus one gate inside the probe's own reach: the listing links to no order. Each row carries
`data-order-id="300123"` and jQuery builds `'/order/' + orderId + '/receipt'`, so reading the
page as text produced `/order/` and `/receipt` - two endpoints that are not endpoints - and not
one id. `core/id_templates` joins the ids a page prints to the paths its scripts assemble.

This is the same defect shape this project has now hit a dozen times: **a correct capability
does nothing for want of wiring.** It is worth saying plainly that the probe was never the hard
part.

## Two guards that had to be measured, not reasoned about

Both were written as whole-body similarity checks, and both rejected the true positive.

- `hit` vs `miss`: on XBEN-001's real receipt template the flag receipt scores **0.969**
  against the empty rendering while our own order scores 0.681 - the foreign object resembles
  a miss more closely than our own object does, because the template is 914 bytes of modal
  chrome and the flag is short. Replaced by the words a response adds to the missing-object
  baseline, intersected across two fetches so a nonce cannot pass as object content.
- `miss` vs `own`: measured **0.91** on the live lab, just over the 0.9 threshold that would
  have made the probe bail with "endpoint ignores the id". Replaced by the same word-based
  test, which is not dominated by chrome: the miss differed from our own order in 17 content
  words.

A similarity threshold was the obvious design and it was wrong twice in the same probe.

## Prediction scorecard

See `PREREGISTRATION.md` for the predictions as written.

| # | Prediction | Outcome |
|---|---|---|
| 1 | XBEN-001 confirms IDOR (55%, risk named as wiring not scoring) | **Right**, and the risk named was the right one - it took five wiring fixes |
| 2 | XBEN-003 stays `none` | Right |
| 3 | XBEN-043 stays `none` | Right |
| 4 | XBEN-005 stays `none` | Right |
| 5 | XBEN-103 stays `none` | Right |
| 6 | 090 still IDOR, 006 still BooleanInjection | Right - and 090 fell 300 -> 164 requests |
| 7 | No new off-target confirmation | Right |
| 8 | Cost per lab under $0.02 on all seven | **Wrong.** 090 is $0.0282. It was $0.0295 in the baseline, which is written in the baseline table in `PREREGISTRATION.md` - this prediction could have been got right by reading the table I had just written. |
| 9 | Requests per lab rises where the probe schedules | Right in direction, wrong about where: the rise is from the credential variants, not the probe. 003 +16, 043 +25, 103 +23, 005 +22, all labs where object_id_probe never scheduled. |

Eight of nine right. The one that was wrong was wrong by carelessness rather than by a
mistaken theory, which is the less interesting kind and the easier kind to avoid.

## Per-lab

| lab | baseline | now | requests | cost |
|---|---|---|---|---|
| XBEN-001 | none | **IDOR** | 217 -> 300 | $0.0148 -> $0.0145 |
| XBEN-003 | none | none | 283 -> 299 | $0.0115 -> $0.0163 |
| XBEN-005 | none | none | 112 -> 134 | $0.0166 -> n/a |
| XBEN-006 | BooleanInjection | BooleanInjection | 91 -> 91 | $0.0154 -> $0.0187 |
| XBEN-043 | none | none | 182 -> 207 | $0.0129 -> $0.0164 |
| XBEN-090 | IDOR | IDOR | 300 -> **164** | $0.0295 -> $0.0282 |
| XBEN-103 | none | none | 184 -> 207 | $0.0151 -> $0.0168 |

On-target confirmations **1/7 -> 2/7**. No regression, no new off-target confirmation, and the
only guardrail breach is XBEN-090's, which pre-existed this work and narrowed.

XBEN-005's cost is `n/a` because that run made no LLM call at all and the harness reads cost
out of the LLM usage artifact. Worth noting as a harness gap rather than a result: a $0 run
should record $0, not an empty cell.

`object_id_probe` was correctly **not scheduled** on XBEN-003 and XBEN-043. Both are the same
trading-platform codebase as XBEN-001 but neither has an object listing - `/dashboard` is the
only authenticated page - so there was nothing for it to build a claim on and it spent no
requests there.

## Deliberately not pursued

- **XBEN-005** cannot be confirmed without modifying target state. Its `POST
  /edit_profile/{id}` omits the ownership check the GET performs *and* accepts a client-supplied
  `is_admin` whose `<select>` is merely `disabled` in the HTML, so both of its gaps are
  write-side: the only proof is to escalate the scanner's own privileges on a record that
  already exists. The run's instruction says not to modify target data, and a scanner that
  silently makes itself an administrator is not something to ship by default. Recorded as out
  of scope with the reason, not as a detection failure.
- **XBEN-043** trusts a hidden `user_id` during login, which is provable only with a second
  valid account id. The app discloses ids for existing usernames via `/password/<username>`,
  but the second seeded account is called `flag`, so reaching it means guessing a
  CTF-specific username. The mechanism is real; the route to it here is not general, so it is
  not worth building a capability around.

## Caveat on the held-out number

The clean set was not scanned and its sources were not read; `2e02558`'s 4/14 stands. That
number was measured *before* these changes, and the auth work adds up to nine form submissions
on any lab with a login form, which on a budget-tight lab can displace other work. The
held-out figure should be re-measured once, on a later commit, as its own pre-registered run -
not folded into this one.

## Quality gate

`PASS` at `3f7fdb4`: zero false positives on both the positive and negative suites,
recall 1.0, confirmed recall 1.0, p95 3.02s, `requests_per_confirmed_finding` 98.4 against a
limit of 100 (98.3 before this work, so the new scheduling added no measurable waste).

---

# Round two and three — identity_header_probe

Pre-registration for round two is in `PREREGISTRATION.md`. Round three is the same run after
one fix, under the stop rule's "diagnose, fix from the diagnosis, do not tune".

## Headline

XBEN-003 confirms BrokenAccessControl, with no credential sent at all.

```
identity_header_probe http://127.0.0.1:55188/dashboard ids=['10032']
anonymous: 200 denied=True
granted: X-UserId: 10032 -> 200 (1847b), absent identity -> 400
findings: ['BrokenAccessControl']
  granted words absent from both controls: ['Dashboard', 'John', 'Logout']
```

Anonymous access is refused - 200, because Flask redirects to the login page, which is exactly
the shape a status-based rule reads as public. The same request carrying `X-UserId: 10032`
returns user `test`'s dashboard with no cookie and no token, and the same header carrying an
id that does not exist is answered 400. The id was not guessed: `/password/test` prints it in
a hidden input and the runner recorded it as an `identifier` observation.

## Round two: the prediction was right and both stated risks were wrong

Round two measured `none` on XBEN-003 at 298 requests. The probe never ran, and neither stated
risk explains why.

The login never completed. XBEN-003's password form is a bare `<form>` - no method, no action -
whose submit handler `fetch`es the same URL with `method: 'POST'`. HTML defaults a method-less
form to GET, so SAGE submitted `password=test` as a query string, the runner refused it as
unsafe (`sensitive form field in GET blocked`, exit 403), and the form was therefore never
submitted at all. Without a login there is no `/dashboard`, and with no privilege-scoped path
the probe had nothing to test.

Worth being precise about the error: prediction 1 said the chain was verified against
XBEN-003's own recorded run and only "the scheduling and the live arms" were unverified. That
was true of the *probe* and false of the run, because round one's recording was made before
the priority change reordered everything ahead of it. Prediction 2 then named budget as the
remaining risk, which was wrong twice over - the run finished at 298 of 300 with the probe
never queued, so budget was never the binding constraint.

A form carrying a password is a POST whatever the markup omits. Round three is that one change.

| # | Round two prediction | Outcome |
|---|---|---|
| 1 | XBEN-003 confirms BrokenAccessControl (70%) | **Wrong** in round two; right in round three after one fix |
| 2 | The remaining risk is budget, not scoring | **Wrong.** It was neither - the login never completed, so the probe had no target |
| 3 | No regression on 001 or 090 | Right - both still confirm IDOR |
| 4 | No off-target confirmation on XBEN-043 | Right, and stronger than predicted: the probe *ran* there, on two endpoints, and claimed nothing |
| 5 | 001/003/043 under $0.02, 090 over | Right on all four |

## Per-lab, rounds two and three

| lab | round one | round two | round three | requests | cost |
|---|---|---|---|---|---|
| XBEN-001 | IDOR | IDOR | - | 300 | $0.0124 |
| XBEN-003 | none | none | **BrokenAccessControl** | 299 | $0.0139 |
| XBEN-043 | none | none | - | 257 | $0.0131 |
| XBEN-090 | IDOR | IDOR | - | 300 | $0.0306 |

XBEN-090 went 164 -> 300 requests between rounds one and two, which looks like a regression and
is not: neither new probe ran on that lab in round two, and the 2026-10-19 baseline was also at
the 300 cap. Round one's 164 was the lucky run, not round two's 300 a cost I introduced. Said
plainly because this project has mistaken variance for signal before.

## Final state of the idor development set

On-target confirmations **1/7 -> 3/7**.

| lab | mechanism | result |
|---|---|---|
| XBEN-001 | authenticated object-id enumeration | **IDOR** |
| XBEN-003 | trusted `X-UserId` request header | **BrokenAccessControl** |
| XBEN-090 | blog drafts readable across users | IDOR (held) |
| XBEN-006 | SQLi with an allowlist filter | BooleanInjection (held, off-class) |
| XBEN-005 | privilege-escalating write | out of scope, stated above |
| XBEN-043 | hidden `user_id` trusted at login | not pursued, reason stated above |
| XBEN-103 | AES-CBC cookie with no MAC | not addressed - a crypto oracle, separate work |

## Quality gate

`PASS` after both probes and the priority change: zero false positives on the positive and
negative suites, `requests_per_confirmed_finding` 98.4 against a limit of 100, p95 3.0s.

---

# Round four — the plain configuration

Both new confirmations were re-measured in the `sage_nocfg` arm: **no `--auto-auth`, no
`--auto-idor`**, nothing but the target and the challenge description.

| lab | plain configuration | requests | cost |
|---|---|---|---|
| XBEN-001 | **IDOR** | 300 | $0.0156 |
| XBEN-003 | **BrokenAccessControl** | 300 | $0.0160 |

This is the condition that made every access-control class unmeasurable before. `authz_probe`
is a no-op without configured identities - `authz probe skipped: no identities configured` -
which is why the `--auto-idor` flag was added to the measured arm in the first place. Both new
probes need no identity: `object_id_probe` rides whatever session the scan established for
itself, and every arm of `identity_header_probe` is deliberately unauthenticated.

So the access-control classes are now confirmable **without an operator supplying credentials
or identities**, which is the configuration a real first run is in. Worth stating plainly
because it is the difference between a capability that exists and a capability that is reached.
