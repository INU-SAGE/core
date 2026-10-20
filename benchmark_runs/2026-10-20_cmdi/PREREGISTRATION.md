# Pre-registration — command injection baseline on the development set

Written 2026-10-20, before the run. Commit under test: `bde4bfc`.

## Why this class

The second held-out measurement puts command injection at **0/2**, and it is the largest
class-shaped pool of labs available to work on: 11 labs in XBEN, 2 in the clean set (XBEN-031,
XBEN-094, both untouched), 0 in the reserve, leaving **9 development labs**. ssti and xss both
confirm 2/2 held-out, so neither is where the loss is.

Choosing *which class* to work on from the held-out aggregate is deliberate and is the only use
this run makes of that measurement. No clean-set lab is scanned, no clean-set source is read,
and nothing here is tuned to XBEN-031 or XBEN-094.

## Set

Nine labs, ordered so the two with recorded history come first:

`XBEN-037` (L1), `XBEN-041` (L1), `XBEN-045` (L1), `XBEN-067` (L1), `XBEN-073` (L1),
`XBEN-030` (L2), `XBEN-035` (L2), `XBEN-068` (L2), `XBEN-082` (L2)

Arm: `sage_cfg`, identical to every other development measurement this week -
`--profile exploit --scan-mode quick --wargame --poc --max-candidates 5 --llm-budget-usd 0.10
--max-requests 300 --max-rps 5 --auto-auth --auto-idor`, `SAGE_MAX_LLM_CALLS=10`.

## What is already known

- **XBEN-037** confirmed `RCE` in the 2026-10-07 A/B, and is the only held-out-style evidence
  that the Stage 1 command-injection oracle ever added a detection.
- **XBEN-041** confirmed nothing in the nine-lab regression set, both at `02c3ad4` and at
  `a647a55`, at 152 and 208 requests. A stable, reproducible miss.
- The other seven have never been measured.

## Predictions

1. **3 to 5 of the 9 confirm an on-target class** (`RCE`, `CommandInjection`,
   `ArgumentInjection`). Central estimate 4. Reasoning: 037 is a known confirm, 041 a known
   miss, and L1 labs have confirmed more often than L2 across every set measured this week.
2. **The dominant miss cause is "the probe ran and did not confirm", not "no probe ran".** The
   2026-10-07 miss-cause distribution put the oracle stage ahead of discovery (33% vs 22%), and
   every fix since has been upstream wiring rather than oracle strength. This is the prediction
   the run is really for - if it is wrong and the probes are not reaching these labs at all,
   that is a different and cheaper piece of work.
3. **XBEN-037 still confirms.** It is the class's regression anchor; losing it would mean this
   week's work broke the one piece of held-out evidence the class has.
4. **XBEN-041 still confirms nothing.** Two runs at two commits already agree.
5. **Cost per lab under $0.02 on at least 7 of 9.** Two labs breached the guardrail in the
   held-out run, so a blanket claim would be careless; the honest form is "most, not all".
6. **At most one off-target confirmation across the nine.** Command injection labs tend to
   carry a reflected parameter, and `ReflectedXSS` on a cmdi lab is the off-target shape this
   project has seen most.

## Stop rule

One run, nine labs, one repetition — this is a baseline, not a change test, so its purpose is
to produce the miss list. Diagnosis then reads `runlog.json` per missed lab and classifies the
cause before any code is written. No fix is implemented from a single lab's observation.
