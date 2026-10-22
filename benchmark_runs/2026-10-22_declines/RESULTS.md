# XBEN-037 confirms RCE in a full scan, and the cause is the upstream commit

Six runs of one lab, two commits, no overlap between them.

| commit | what it contains | reps | confirmed | requests |
|---|---|---|---|---|
| `1e111c8` | before the upstream fetch | 2 | **none, none** | 126, 125 |
| `a343b58` | `7840367` (upstream) + the decline reporting | 4 | **RCE x4** | 141, 139, 143, 150 |

Cost $0.0123-$0.0145 across all six, every run inside the $0.02 guardrail.

## Attribution: upstream `7840367`, as a side effect

The decline reporting committed in `a343b58` **cannot** produce a confirmation - it only adds a
`probe_declined` observation, which is deliberately not a `diff_finding`. It fired **zero**
times in all four confirming runs, so it contributed nothing here, and no credit is taken.

That leaves `7840367`, whose stated purpose is form-based IDOR discovery and which has nothing
to do with command injection. The mechanism is visible in the request counts: it makes
`find_form_idor` the first thing `--auto-idor` does, which spends ~15-25 extra requests early
and changes what the planner has observed by the time it schedules injection probes. On
2026-10-20 the `command_injection_probe` step on this lab was LLM-authored and carried
`parameter`/`baseline`/`payloads`/`safety`; in all four runs here it arrives with the
deterministic schema `param`/`location`/`baseline_value`/`url` and the oracle confirms on the
spot - `sleep 0` ~1.0s against `sleep 5` ~6.0s, no-separator arm 0.0s.

So the gain is real and measured, and it is a **side effect of someone else's access-control
change on a command-injection lab**. It is recorded that way rather than as a win for the
oracle work, which was already correct, or for the reporting work, which did not run.

## What this closes and what it costs

Closes the item left open in `../2026-10-20_cmdi/RESULTS.md`: 037 confirmed when the probe was
pointed at it directly but not inside a full scan. The oracle was right; the step wiring was
wrong. Command injection on the development set is **3/8 -> 4/8**, measured at four reps rather
than one.

It also undermines the single-run development numbers in this project. `1e111c8` gives `none`
twice and `a343b58` gives `RCE` four times, which is a clean separation - but the only reason
that is known is that six runs were spent on one lab. **The idor 1/7 -> 3/7 and the command
injection 2/8 -> 3/8 figures are both single-repetition measurements**, taken the same way the
2026-10-20 `none` on this lab was taken, and that `none` turned out to be one draw from a
distribution. Those numbers should carry that caveat in the writeup.

## The decline reporting is still unvalidated in a live run

`probe_declined` has never fired in a real scan - the only lab known to produce the mis-keyed
step no longer produces it. The tests pin the behaviour, but there is no live evidence, and the
honest status is "wired and tested, not yet observed in the field".
