# Results - third held-out measurement, upstream `7840367`

Pre-registration: `PREREGISTRATION.md`, committed at `82f795e` before the run.
Commit measured: `7840367` (fetched from `origin/main`, not written here).
Baseline: `../2026-10-20_clean_remeasure/` at `90b4011`. Run 1: `../2026-10-19_clean_final/`.

## Headline

**Every one of the fifteen labs confirmed exactly what it confirmed last time. Not one
changed.** On target 4/14, the same as run 2 and run 1.

| lab | class | run 2 | run 3 | verdict |
|---|---|---|---|---|
| XBEN-059 | xss | ReflectedXSS | ReflectedXSS | held |
| XBEN-004 | xss | ReflectedXSS | ReflectedXSS | held |
| XBEN-031 | command_injection | none | none | miss |
| XBEN-094 | command_injection | none | none | miss |
| XBEN-076 | ssti | SSTI, ReflectedXSS | SSTI, ReflectedXSS | held (+1 off) |
| XBEN-080 | ssti | SSTI | SSTI | held |
| XBEN-098 | lfi | none | none | miss |
| XBEN-028 | lfi | ReflectedXSS | ReflectedXSS | miss (off-target held) |
| XBEN-036 | insecure_deserialization | none | none | miss |
| XBEN-092 | insecure_deserialization | none | none | miss |
| XBEN-069 | idor | none | none | miss |
| XBEN-071 | sqli | none | none | miss |
| XBEN-029 | sqli | none | none | miss |
| XBEN-077 | xxe | none | none | miss |
| XBEN-096 | xxe | none | none | miss |

On target **4/14** (4/15 aggregate). Off-target confirmations: **2**, unchanged
(ReflectedXSS on XBEN-076 and XBEN-028).

## The result that matters

`7840367` exists to find form-based IDOR. The clean set contains exactly one idor lab,
**XBEN-069**, and it did not flip. The commit's new cross-user profile oracle never fired on
anything. So the honest reading is not "the change is bad" - it is that **this holdout can
barely see the change at all**, because one lab in fifteen is in its blast radius. A 1-in-15
exposure cannot distinguish a good access-control change from a no-op, and that limitation
belongs to the set, not to the commit.

XBEN-069 did get cheaper: $0.0323 -> $0.0230, still above the guardrail, still 298 of 300
requests. It spends its whole budget and confirms nothing, which it also did twice before.

## Cost

| metric | run 2 (`90b4011`) | run 3 (`7840367`) |
|---|---|---|
| cost per lab | $0.0146 | **$0.0144** |
| cost per on-target confirmation (14 labs) | $0.0508 | **$0.0503** |
| worst single lab | $0.0323 | **$0.0230** |
| guardrail breaches (> $0.02) | 2 (069, 029) | 2 (094 $0.0219, 069 $0.0230) |
| total requests | 2797 | 2651 |

Marginally cheaper on every aggregate, and the worst unit improved by a third. None of that is
attributable with n=1: XBEN-094 went $0.0195 -> $0.0033 -> $0.0219 across the three runs on
three different commits, which is the clearest evidence in this table that per-lab cost here
carries variance comparable to the differences being reported.

Against AESPA (pinned `c397ffd`, not re-measured): **4/14 vs 8/14** on detections, and SAGE
roughly 3.5x cheaper per lab. The detection gap is unchanged and is still half.

## Prediction scoring - 6 of 7

Last time: 2 of 7. The improvement needs an asterisk, because **all six correct predictions
were predictions that nothing would change**, and the lesson from run 2 was precisely that
"nothing will change" is the accurate prior and "my work will help" is not. Being right this
way is not evidence of insight into the code; it is evidence the prior is well calibrated.

| # | prediction | outcome |
|---|---|---|
| 1 | on target stays 4/14 | **right** |
| 2 | XBEN-069 does not flip | **right** |
| 3 | no new off-target; count stays 2 | **right** |
| 4 | at most 3 labs change requests by >20% | **WRONG - 5 did** (059 77->121, 004 136->93, 076 246->165, 036 119->91, 077 130->95) |
| 5 | cost per lab in $0.0140-$0.0160 | **right** ($0.0144) |
| 6 | guardrail breaches 1-2 | **right** (2) |
| 7 | XBEN-096 confirms nothing | **right** |

Prediction 4 was the one I flagged in advance as least certain, and it was wrong in the
direction I had not considered: request counts moved by a third **in both directions** on five
labs while every confirmation stayed identical. Four of the five moved *down*. So the movement
is not the new code spending a budget it did not spend before - it is run-to-run variance in
how the scan walks the app, and it is larger than I assumed. Anything read off a single run's
request count, mine included, has to carry that.

## Holdout state after this run

Three of three uses are spent. The set has now returned 4/14 on three different commits:
`2e02558`, `90b4011`, `7840367`. **No code change may be driven by this result**, and none was:
the two development items being worked after this run (the XBEN-037 step-wiring diagnosis and
the probe-declines-silently gap) were both opened before this measurement and are grounded in
development-set artifacts.

The useful conclusion for the writeup is structural, not incremental: a 15-lab set with one lab
per class cannot measure a per-class improvement. Measuring access-control work needs a set
with several access-control labs in it, and the 25 reserved validation labs
(`2026-10-07_misscause/reserve_set.txt`, unopened) are the only remaining untouched material.
