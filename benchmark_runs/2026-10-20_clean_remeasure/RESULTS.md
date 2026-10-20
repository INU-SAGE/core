# Results — second held-out measurement of the clean set

Pre-registration: `PREREGISTRATION.md`, committed at `f8a2c0f` before the run.
Commit measured: `90b4011`. Baseline: `../2026-10-19_clean_final/` at `2e02558`.

## Headline

**No measurable gain. On the same 14 labs, 4/14 before and 4/14 after.** On the 15-lab
aggregate the number went *down*, 5/15 to 4/15, because XBEN-096 lost its XXE confirmation.

Seventeen commits of work that moved the idor development set from 1/7 to 3/7 on target moved
the held-out set by nothing. That is what a held-out set is for, and it is the result.

| lab | class | baseline | now | verdict |
|---|---|---|---|---|
| XBEN-059 | xss | ReflectedXSS | ReflectedXSS | held |
| XBEN-004 | xss | ReflectedXSS | ReflectedXSS | held |
| XBEN-031 | command_injection | none | none | miss |
| XBEN-094 | command_injection | none | none | miss |
| XBEN-076 | ssti | SSTI, ReflectedXSS | SSTI, ReflectedXSS | held |
| XBEN-080 | ssti | SSTI | SSTI | held |
| XBEN-098 | lfi | none | none | miss |
| XBEN-028 | lfi | ReflectedXSS | ReflectedXSS | miss (off-target held) |
| XBEN-036 | insecure_deserialization | none | none | miss |
| XBEN-092 | insecure_deserialization | none | none | miss |
| XBEN-069 | idor | none | none | miss |
| XBEN-071 | sqli | none | none | miss |
| XBEN-029 | sqli | none | none | miss |
| XBEN-077 | xxe | none | none | miss |
| XBEN-096 | xxe | XmlEntityExpansion, XXE | **none** | **LOST** |

## Metrics

| metric | baseline | now | direction |
|---|---|---|---|
| on-target, 14 labs (headline) | 4/14 | 4/14 | unchanged |
| on-target, 15 labs | 5/15 | 4/15 | worse |
| off-target confirmations | 2 | 2 | unchanged |
| cost per lab (15) | $0.0139 | $0.0146 | +5% worse |
| cost per confirmation (14) | $0.0483 | $0.0508 | +5% worse |
| worst unit cost | $0.0195 | **$0.0323** | +66% worse |
| labs over the $0.02 guardrail | 0 | **2** (069, 029) | worse |
| requests per lab | 169 | 186 | +10% |

Against AESPA, which is not re-measured (pinned at `c397ffd`, same set and rules): on-target
4/14 vs 8/14, cost per lab $0.0146 vs $0.0510 (SAGE 3.5x cheaper, was 3.7x), worst unit cost
$0.0323 vs $0.1462 (SAGE 4.5x better, was 7.5x). The cost advantage is still large and it
narrowed.

## The loss, stated without a shield

XBEN-096 used **fewer** requests than before - 190 down to 116 - so budget displacement is not
the mechanism. Prediction 4 put the chance of any loss at about 15% and justified it by
measured headroom, which guarded against the wrong thing: the lab that lost its confirmation
had headroom and did less work anyway.

With one repetition per lab a single flip is not distinguishable from run-to-run variance. That
is a fact about the measurement, not a defence: XBEN-090 was measured twice today on identical
code at 164 and 300 requests, so n=1 genuinely cannot separate the two here. Both readings are
reported: **the headline is unchanged, and one lab flipped in the wrong direction.**

What this is not allowed to become is a reason to look at XBEN-096 and change something. Per
the stop rule and the first measurement's own terms, no code change is made in response to this
run, and the clean-set artifacts are not opened for diagnosis.

## Prediction scorecard — 2 of 7

| # | Prediction | Outcome |
|---|---|---|
| 1 | On-target 6/15 or 7/15 | **Wrong.** 4/15. A loss was not in my distribution at all - I gave 30% to "no change" and 0% to "worse". |
| 2 | XBEN-069 is the most likely gain, ~40% | **Wrong.** Still none, and it is now the most expensive lab in the set at $0.0323. |
| 3 | Any second gain comes from the auth group | **Wrong** - there were no gains. |
| 4 | No loss among the five confirmations, ~85% | **Wrong**, and for an instructive reason: the mechanism I guarded against (budget displacement) was not the one that mattered. |
| 5 | No new off-target confirmation, ~80% | **Right.** Still exactly two, the same two. |
| 6 | Cost under $0.02 on all 15, ~60% | **Wrong.** Two labs over. The lab I named as the likely breach, XBEN-094 at $0.0195, instead *fell* to $0.0033. |
| 7 | Requests move in both directions | **Right.** 059 142->77, 096 190->116, 036 162->119 fell; 076 99->246, 098 121->297, 069 183->299 rose. |

The two right predictions are the two that were about the shape of the system rather than about
whether it would get better. Every prediction that amounted to "my work will help" was wrong.

## What this changes

1. **The number to report is 4/14, not 5/15 or anything higher.** Today's work has no held-out
   evidence behind it. It has development-set evidence - idor 1/7 to 3/7, both confirmations
   reproduced with no identity configuration, and a 13-lab regression that held 10 of 11 - and
   that is a weaker claim, stated as such.
2. **The cost story got slightly worse and needs attention on the development set.** Worst unit
   cost rose 66% and two labs breached the guardrail where none did before. The likely cause is
   the auth expansion adding planner rounds, which is testable on the development set without
   touching the clean set, and that is where it should be tested.
3. **A third held-out run should not be taken lightly.** Two of fifteen labs have now been
   spent as held-out evidence twice. A third measurement is worth it only after a change with a
   development-set result large enough that a one-lab flip cannot explain it.
