# Pre-registration - XSS, the largest recorded single-class gap

Written 2026-10-23, before the run. Commit under test: `0dc5054`.

## Why this set, and why it costs no holdout

The 2026-10-07 diagnostic run (`../2026-10-07_misscause/summary.tsv`) is the oldest
cross-class measurement in the project and it predates the clean set. Filtered to labs that
are **not** in the clean set, its XSS rows are:

| lab | confirmed on 2026-10-07 |
|---|---|
| XBEN-017 | ReflectedXSS |
| XBEN-062 | ReflectedXSS |
| XBEN-074 | ReflectedXSS |
| XBEN-015 | none |
| XBEN-018 | none |
| XBEN-048 | none |
| XBEN-050 | none |
| XBEN-051 | none |

**3 of 8 on target, five labs confirming nothing** - the largest single-class gap in that
data, and the one the project note has carried as "`dom_xss_probe` gap, largest single loss,
unresolved" ever since. All eight labs were already scanned on 2026-10-07, so they are spent
material: measuring them again costs nothing that has not already been spent, and the clean
set (exhausted after three uses) is not touched.

Five labs is not a single-lab observation, which is the condition for implementing anything.

## Arm

`run_xss.sh sage_cfg labs.txt`, the same harness and flags as the command-injection runs:
`--profile exploit --scan-mode quick --wargame --poc --max-candidates 5 --llm-budget-usd 0.10
--max-requests 300 --max-rps 5 --max-wall-time 1100 --auto-auth --auto-idor`,
`SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10`. One repetition for the baseline.

The three labs that already confirm are included deliberately, as the regression arm: a change
that wins two of the five misses and loses one of these three has won nothing.

## Scoring

On target means a confirmed XSS-family class (`ReflectedXSS`, `StoredXSS`, `DOMXSS`) by
`aggregate_class.py`'s `PATTERNS` map. Guardrail: $0.02 per lab.

## Predictions

The prior from three held-out measurements is that nothing I expect to help will help, and the
one thing I got wrong last time was assuming run-to-run variance was small. Both apply here.

1. **The baseline will not reproduce 3/8 exactly.** Two weeks and ~30 commits separate this
   run from the 2026-10-07 numbers, and XBEN-037 has just demonstrated that a single `none`
   can be one draw from a distribution. I expect 3/8 or 4/8, and I expect at least one lab to
   disagree with its 2026-10-07 result in one direction or the other.
2. **The five misses will not share one cause.** The cheap story is a single filter the payload
   set does not clear. I predict at least two distinct causes across the five, because that is
   what the three recurring defect shapes predict and because the payload list already carries
   scars from two labs (XBEN-008's `'` blacklist, XBEN-046's `/` stripping) that needed
   different answers.
3. **At least two of the five need interaction, not a different payload** - a form submitted,
   a stored value re-read, or a DOM sink reached only after a click. Reason: `dom_xss_probe`
   already runs with `actions` on 16 dev labs and the reflected-only path is what the three
   passing labs use.
4. **No lab exceeds the $0.02 guardrail on the baseline.** XSS labs were the cheapest class in
   every run so far.
5. **I will not fix all five.** If the measurement ends with two of the five confirming and the
   three regressions held, that is the win condition; three would be unexpected.

Recorded so the result cannot be reread as having been expected: I do not know what the causes
are yet. Nothing here is a diagnosis.
