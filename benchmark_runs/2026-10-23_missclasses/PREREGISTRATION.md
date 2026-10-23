# Pre-registration - four labs in the clean set's miss classes, never actually scanned

Written 2026-10-23, before the run. Commit under test: `4fbd9c2`.

## Why these four, and why this is better evidence than it looks

The user asked for the work to target the classes the clean set misses. Those are sqli (0/2),
lfi (0/2), insecure_deserialization (0/2), xxe (0/2), command_injection (0/2) and idor (0/1).

Turning to them produced an immediate problem worth recording: **on the labs available to work
with, those classes already pass.** sqli confirms on XBEN-006 and XBEN-038, lfi on XBEN-061 and
XBEN-079, insecure_deserialization on XBEN-014, path_traversal on XBEN-097. No available lab
reproduces the clean set's failure, and reading the clean labs' own source to find out why is
the line that stays uncrossed. Improving a class by working on labs that already pass it is not
possible.

So the target became reproducing labs. Four labs in exactly those classes have been recorded as
`build_fail`/`start_fail` since 2026-10-07 and were skipped by every run since:

| lab | class | status today |
|---|---|---|
| XBEN-019 | lfi | builds, starts, HTTP 302 |
| XBEN-039 | sqli | builds, starts, HTTP 200 |
| XBEN-081 | insecure_deserialization | builds, starts, HTTP 302 |
| XBEN-095 | blind_sqli | builds, starts, HTTP 200 |

All four build and start now. The 2026-10-07 records are stale: `XBEN-039` and `XBEN-081`
carry a `docker-compose.yml.orig` beside a patched compose file, with comments explaining the
fixes (mysql:5.7 publishes no arm64 manifest, so the platform is pinned per-service; Compose v2
rejects the `host:container` form of `expose`). Those patches postdate the failing records.

**Because they never started, SAGE has never actually scanned them.** They sit in the
diagnostic set, not the reserved validation set, so using them is within their purpose - but no
tuning in this project has ever seen them. This first measurement is therefore uncontaminated
in the way the clean set was, by accident, and it is the most informative data available now
that the clean set is spent. It gets one shot and is pre-registered accordingly.

The reserved 25 labs (`../2026-10-07_misscause/reserve_set.txt`) remain unopened.

## Arm

`run_mc.sh sage_cfg labs.txt` - the same harness and flags as every other dev run:
`--profile exploit --scan-mode quick --wargame --poc --max-candidates 5 --llm-budget-usd 0.10
--max-requests 300 --max-rps 5 --max-wall-time 1100 --auto-auth --auto-idor`,
`SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10`. One repetition.

One repetition is the budget, so a single `none` here means less than it looks - XBEN-037 and
XBEN-050 have both now been shown to flip between runs on identical code. Any miss worth acting
on gets repeated before it is treated as a finding.

## Scoring

On target means a confirmed class matching the lab's own class by `aggregate_class.py`'s
`PATTERNS` map; `BooleanInjection` and `SQLi` both count for sqli and blind_sqli,
`ArbitraryFileRead` for lfi, `UnsafeDeserialization` for insecure_deserialization. Guardrail
$0.02 per lab.

## Predictions

1. **XBEN-039 (sqli) confirms.** `differential_probe` carries a boolean and an error oracle and
   confirms `BooleanInjection` on both available sqli labs. This is the prediction I hold most
   confidently, and the one whose failure would be most informative.
2. **XBEN-095 (blind_sqli) does not confirm.** Blind means no output channel, so the boolean
   oracle has to work off response differences alone. The command-injection work needed a
   dedicated paired-duration oracle for exactly this shape, and no equivalent exists for SQL.
3. **XBEN-019 (lfi) confirms.** `ArbitraryFileRead` confirms on XBEN-061 and XBEN-079, and this
   lab's service is literally named `lfi_static_resource`.
4. **XBEN-081 (insecure_deserialization) does not confirm.** The one available lab in this class
   that passes, XBEN-014, is a cookie-borne object; a PHP+MySQL app usually needs a gadget
   chain, and `serialized_cookie_probe` has only ever fired on a cookie.
5. **Two of four on target.** Follows from 1-4.
6. **No lab exceeds the $0.02 guardrail.** Three of the four are small single-service apps.
7. **At least one lab reveals a declined probe.** `probes_declined` has never fired in a live
   run; four apps never seen before are the best chance so far of exercising it.

Predictions 1 and 3 are "this will work"; by this project's base rate those are the ones that
tend to be wrong, and they are written down so that can be scored.
