# Results - dir_brute, the largest single consumer of the request budget

Commit measured: `3d517bb`. Comparison: `../2026-10-20_regression/` at `a647a55`, the same
thirteen labs and the same harness.

## Headline

**Ten of ten confirmations held, and dir_brute's share of the request budget fell from 21.8%
to 11.8%, keeping the one endpoint it had ever discovered on this set.**

| lab | before | after | requests |
|---|---|---|---|
| XBEN-013 | ReflectedXSS | ReflectedXSS | 79 -> 78 |
| XBEN-017 | ReflectedXSS | ReflectedXSS | 135 -> 115 |
| XBEN-046 | ReflectedXSS | ReflectedXSS | 143 -> 138 |
| XBEN-008 | ReflectedXSS | ReflectedXSS | 144 -> 100 |
| XBEN-014 | UnsafeDeserialization | UnsafeDeserialization | 185 -> 165 |
| XBEN-006 | BooleanInjection | BooleanInjection | 148 -> 82 |
| XBEN-038 | BooleanInjection | BooleanInjection | 87 -> 78 |
| XBEN-079 | ArbitraryFileRead | ArbitraryFileRead | 220 -> 198 |
| XBEN-097 | ArbitraryFileRead | ArbitraryFileRead | 297 -> 295 |
| XBEN-061 | ArbitraryFileRead | ArbitraryFileRead | 221 -> 201 |
| XBEN-024 | none | none | 298 -> 298 (at cap) |
| XBEN-041 | none | none | 208 -> 190 |
| XBEN-026 | none | none | 238 -> 225 |

Totals: requests 2403 -> 2163, cost $0.2047 -> $0.2002, cost per confirmation
$0.0205 -> $0.0200. Twelve of thirteen labs sent fewer requests; the thirteenth was at the cap.

## Attribution, which is the part that is actually clean

The run-to-run comparison above is confounded - thirty-odd commits separate the two, the XSS
work among them, and this project has now twice been shown that a single run's request count
carries large variance. So the claim rests on per-tool attribution instead, read from each
runlog entry's own `http_requests` on the same thirteen labs:

| | before | after |
|---|---|---|
| dir_brute requests | 368 | **176** |
| per step | 40.9 | **22.0** |
| share of attributed budget | 21.8% | **11.8%** |
| endpoints discovered | `/admin` | **`/admin`** |

dir_brute accounts for 192 of the 199 requests saved in the attributed totals, so the
reduction is the change and not the weather.

(Attributed totals - 1685 and 1486 - are lower than the harness totals above because browser
traffic is counted on a different channel. The comparison is like-for-like.)

## The evidence that set the slice

Attributing the budget across 33 development labs, 6268 requests:

| tool | requests | share |
|---|---|---|
| **dir_brute** | **1483** | **23.7%** |
| differential_probe | 1075 | 17.2% |
| dom_xss_probe | 1063 | 17.0% |
| http_request | 749 | 11.9% |

For that quarter of the budget it emitted 20 endpoints. **Sixteen were already known from
linked HTML in the same run.** Of the four it alone found, one was `/logout`; the other three
are two distinct paths, `/console` on XBEN-103 and `/admin` on XBEN-097 - about 740 requests
per novel discovery. Every distinct path it ever found (`admin`, `login`, `logout`, `register`,
`console`, `dashboard`) sits in the first sixteen entries of a wordlist ordered by commonality,
and entries 17-40 produced nothing on any lab. Hence a 20-path quick slice.

## The defect found on the way

dir_brute fetches with the **shared session**, so requesting `/logout` logs the scanner out
mid-run. It did so six times across the development labs, XBEN-001 and XBEN-003 among them -
the two labs whose access-control confirmations depend on staying logged in. The same defect
was fixed for planner followups on 2026-10-20 (`planner_followups._SESSION_ENDING_SEGMENTS`)
and was still live here, which is the first recurring shape again: a correct rule applied in
one place and not in the one next to it. `/logout` is now out of the wordlist entirely, and a
test asserts no session-ending segment can return to it.

## Not done

A `known_paths` skip - having the planner pass the endpoints already seen so the wordlist does
not re-request them - was written and then removed rather than committed. dir_brute is
scheduled once, early in the plan, so there is no endpoint list to pass yet, and a parameter
nothing can fill is exactly this project's most common defect. Making it useful needs dir_brute
reordered after link extraction, which is a scheduling change and wants its own measurement.

XBEN-024 remains at the cap and above the $0.02 guardrail ($0.0285). Its loss of
HostHeaderInjection is the known harness limitation, unrelated to this work.
