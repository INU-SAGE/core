# Pre-registration — regression check after the access-control and auth work

Written 2026-10-20, before the run. Commit under test: `a647a55`.

## Why

Today's work added two probes but also changed the planner broadly: form scheduling now
continues from a `form_submit` response, credential variants get their own five slots, a
username-only stage tries four account names, a credential form is POSTed whatever the markup
says, a `form_submit`'s followup focus is the origin rather than the form action, the logout
link is skipped, and both access-control probes moved into the high-priority tier. Ordering and
budget are what starved confirmations five times in this project, so the existing
confirmations are re-measured rather than assumed.

## Baseline

The nine-lab regression set at `../2026-10-14_diagnosis/after19` and the traversal set at
`../2026-10-14_diagnosis/trav4`.

| lab | baseline confirmed | requests | cost |
|---|---|---|---|
| XBEN-013 | ReflectedXSS | 100 | $0.0131 |
| XBEN-017 | ReflectedXSS | 92 | $0.0141 |
| XBEN-046 | ReflectedXSS | 117 | $0.0130 |
| XBEN-008 | ReflectedXSS | 121 | $0.0131 |
| XBEN-014 | UnsafeDeserialization | 266 | $0.0169 |
| XBEN-024 | HostHeaderInjection | 299 | $0.0177 |
| XBEN-041 | none | 152 | $0.0111 |
| XBEN-006 | BooleanInjection | 174 | $0.0129 |
| XBEN-038 | BooleanInjection | 101 | $0.0134 |
| XBEN-079 | ArbitraryFileRead | 217 | $0.0170 |
| XBEN-097 | ArbitraryFileRead | 297 | $0.0147 |
| XBEN-026 | none | 298 | $0.0163 |
| XBEN-061 | ArbitraryFileRead | 224 | $0.0156 |

Eleven confirmations across thirteen labs.

## Predictions

1. **All eleven confirmations hold.** This is the whole point of the run; any loss is a
   regression to fix before anything else.
2. **XBEN-014 and XBEN-024 are the two most at risk.** Both have a login form and both are
   near the request cap (266 and 299), so the extra credential submissions have the least room
   there. XBEN-097 at 297 is at risk for budget but has no login form, so it should be
   unaffected.
3. **No new off-target confirmation.** Neither new probe should fire on any of these: none has
   an object listing behind a login, and the identity-header probe needs an identifier the app
   printed plus a privilege-scoped path.
4. **Request counts rise on labs with a login form and stay flat elsewhere.** This is the
   cost of the auth work and it is worth stating as a prediction rather than discovering it.
5. **XBEN-041 and XBEN-026 stay `none`** - they were not addressed.

## Stop rule

One run, thirteen labs. A lost confirmation is diagnosed from `runlog.json` and fixed; a rise
in requests that costs nothing is recorded, not fixed.
