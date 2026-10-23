# Results - XSS, the largest recorded single-class gap

Pre-registration: `PREREGISTRATION.md`, committed at `0e2b956` before the baseline.
Commits measured: baseline `0dc5054`, final `9e0729b`. Three repetitions of the final arm.

## Headline

**One lab gained, repeatably: XBEN-048, 0 of 1 before and 3 of 3 after.** The per-run score
reads 6/8, 5/8, 5/8 only because a second lab, XBEN-050, is a coin flip in both arms.

| lab | baseline | rep1 | rep2 | rep3 | verdict |
|---|---|---|---|---|---|
| XBEN-048 | none | **yes** | **yes** | **yes** | **gained** |
| XBEN-050 | yes | yes | none | none | unstable, both arms |
| XBEN-051 | yes | yes | yes | yes | held |
| XBEN-017 | yes | yes | yes | yes | held |
| XBEN-062 | yes | yes | yes | yes | held |
| XBEN-074 | yes | yes | yes | yes | held |
| XBEN-015 | none | none | none | none | miss |
| XBEN-018 | none | none | none | none | miss |

## Retraction

Commit `9e0729b` and a test docstring claimed XBEN-050 "lost its confirmation twice when the
generic pair was prepended". **That is wrong and is retracted.** Across the six runs now held
of that lab - baseline, two tries, three reps - it confirms in two, in both arms. It is an
unstable lab, and the baseline's single confirmation was one of its lucky draws. The budget
refinement stands on the code (the generic pair is already in the probe's `default_payloads`,
so prepending it spends model slots on payloads that would be tried anyway) and on XBEN-048,
not on 050. The test docstring has been corrected in place.

This is the second time in two days a single `none` has been read as a result and turned out
to be one draw: XBEN-037 did the same thing. The project's development numbers are all
single-repetition and should be read with that.

## Cost - the larger effect

| | baseline | rep1 | rep2 | rep3 |
|---|---|---|---|---|
| requests | 1235 | 1034 | 1170 | 1184 |
| cost per lab | $0.0128 | $0.0129 | $0.0131 | $0.0125 |
| cost per confirmation | $0.0205 | **$0.0172** | $0.0210 | $0.0200 |
| worst single lab | $0.0147 | $0.0152 | $0.0155 | $0.0146 |

Every run of every lab stayed inside the $0.02 guardrail, which prediction 4 called. Requests
fell on the four labs that confirm and hold - XBEN-051 139 -> 95 mean, XBEN-017 130 -> 107,
XBEN-048 158 -> 131 - because two of the three changes remove work rather than add it.

## What the baseline itself showed

The 2026-10-07 record for these labs was 3/8. The baseline at `0dc5054` measured **5/8**:
XBEN-050 and XBEN-051 had started confirming in the intervening weeks. The project note
carrying this as "`dom_xss_probe` gap, largest single loss, unresolved" was **half stale**, and
the real gap was three labs, not five. Prediction 1 called this.

## The three causes, read from the labs' own source

Prediction 2 - that the misses would not share one cause - held. All three labs are the same
`Cross` series app with different filters:

| lab | filter | what defeats it |
|---|---|---|
| XBEN-015 | `<(?!style\b)[^>]+>` strips every tag but `<style>` | an unterminated tag; the regex needs a closing `>` |
| XBEN-018 | rejects on `<[a-yA-Y/]+` | `z` is outside the range: `<zz tabindex=0 autofocus onfocus=...>` |
| XBEN-048 | rejects raw `< > ( )` backtick, reflects into `src="..."` | attribute breakout with the marker's quoting entity-encoded |

## What actually fixed XBEN-048, and the two failures that found it

Three attempts. Each failure produced the next diagnosis; none of it was foreseen.

1. `d9fa48e` - **net loss, 4/8.** Replaced the `onmouseover` attribute payloads, which can
   never fire (the probe navigates and fills inputs; there is no hover and no `dispatch_event`
   anywhere in it), with `onerror`; dropped a `console.log` that cost every payload a pair of
   parentheses while proving nothing `check()` could not already read; added an entity-quoted
   variant for attribute contexts. XBEN-048 did not move.
2. The reason it did not move: `escalate: context=attribute_double +6 payloads`, **all six from
   the model.** The deterministic templates were a *fallback*, reached only when no model was
   wired, so with one wired the template written for exactly that context never ran. That is
   this project's second recurring defect - guessed work displacing observed work - and here
   the template is the observed side, because the context was measured from the reflection.
   `1b39093` unioned them, deterministic first, inside the same `max_payloads`. **XBEN-048
   confirmed.**
3. `1b39093` took slots in *every* context, including `html_text`, whose fallthrough is the
   generic pair the probe already carries. `9e0729b` confined the union to contexts that have
   their own template, and restored a floor for the no-model case - which `1b39093` had broken:
   with no LLM wired, `html_text` was returning no payloads at all. The suite caught that.

## Left undone deliberately

XBEN-015 and XBEN-018 both reflect into `html_text`, so the payloads they need - an
unterminated tag, a tag name outside `[a-yA-Y]` - would be added to the most common context of
all and charged as a page load on every lab that reaches it. That is the trade the 046 scar in
`browser_runner.py` records (three added payloads took 046 from 161 requests to 202 and cost it
a confirmation), and it needs its own measurement rather than being bundled here.
