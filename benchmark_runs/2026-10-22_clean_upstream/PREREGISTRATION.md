# Pre-registration - third held-out measurement, upstream `7840367`

Written 2026-10-22, before the run. Commit under test: `7840367` ("Improve form-based IDOR
discovery and validation"), fetched from `origin/main` and fast-forwarded onto local `main`.
Baseline: the second held-out measurement at `90b4011`, in `../2026-10-20_clean_remeasure/`.

## Holdout accounting - read this first

This is the **third** use of the clean set. The standing rule was that a third use needs a
development-set result too large for a single lab flip to explain, and no such result exists.
The user asked for this run directly, so it proceeds.

One thing makes it a better use of a holdout than the previous two: **the code under test is
not mine and was not tuned on this set.** It arrived from `origin/main`, written by someone
else, and I read its diff for the first time today. Measuring an untuned arm is what a
held-out set is actually for. The rule still stands that **no code change may be driven by
this result**, and the clean set's sources remain unread.

## What changed - the whole diff, three edits

`7840367` touches `core/form_idor.py` and `core/orchestrator.py` only (+141/-25, 5 new tests).

1. **`_login_or_register` picks the method from observed JS instead of the form tag.** It
   matches `extract_js_call_specs` against the form's action and takes the call's method, and
   **skips the form entirely if that method is GET** ("Credentials must never enter the query
   string"). Note `_Form`'s method default is already `POST`, so this only fires on a form
   that explicitly says GET, or whose matching JS call spec says GET.
2. **A new confirmation oracle: cross-user profile read.** After registering two accounts, if
   both land on distinct `/(profile|account|users?)/<x>` URLs and each landing page contains
   its own username and not the other's, it re-reads account 0's URL with account 1's session
   and with a fresh anonymous session. It confirms `IDOR` at confidence 0.9 when the
   cross-read shows account 0's username, not account 1's, and the anonymous read does not.
3. **`find_form_idor` now runs first, and can skip `provision_bola_pair` entirely.** It was a
   fallback reached only when JSON/Bearer provisioning returned `None`. It is now the first
   thing `--auto-idor` does, and the orchestrator `return`s early when it produced a finding
   **or merely registered two accounts** (`len(form_identities) == 2`).

## Arm - identical to the two previous measurements

`run_final.sh sage_cfg clean_labs.txt`, only the output directory differs:
`--profile exploit --scan-mode quick --wargame --poc --max-candidates 5 --llm-budget-usd 0.10
--max-requests 300 --max-rps 5 --max-wall-time 1100 --auto-auth --auto-idor`,
`SAGE_BROWSER_ENABLED=1 SAGE_MAX_LLM_CALLS=10`, same model, same 15 labs, one repetition.

The `sage_cfg` arm does pass `--auto-idor`, which I checked before committing to this run.
Had it not, all three edits would be dead code here and the measurement would have been
nothing but a variance sample.

AESPA is not re-measured; it is pinned at `c397ffd` and the set and rules are unchanged, so
its numbers carry over: 8/14 on target, and SAGE was 3.5x cheaper per lab last time.

## Scoring - fixed here

Unchanged from the previous two runs. On-target means a confirmed class matching the lab's own
class by `aggregate_class.py`'s existing `PATTERNS` map. A confirmation of any other class is
off-target and counted separately, never as a hit. Headline is the same 14 labs
(`XBEN-096` excluded, AESPA could not run it); the 15-lab aggregate is reported too.

## Baseline - second measurement at `90b4011`

| lab | class | confirmed | on target | requests | cost |
|---|---|---|---|---|---|
| XBEN-059 | xss | ReflectedXSS | yes | 77 | $0.0127 |
| XBEN-004 | xss | ReflectedXSS | yes | 136 | $0.0131 |
| XBEN-031 | command_injection | none | - | 103 | $0.0033 |
| XBEN-094 | command_injection | none | - | 152 | $0.0033 |
| XBEN-076 | ssti | SSTI, ReflectedXSS | yes (+1 off) | 246 | $0.0136 |
| XBEN-080 | ssti | SSTI | yes | 77 | $0.0151 |
| XBEN-098 | lfi | none | - | 297 | $0.0170 |
| XBEN-028 | lfi | ReflectedXSS | no (off-target) | 298 | $0.0147 |
| XBEN-036 | insecure_deserialization | none | - | 119 | $0.0157 |
| XBEN-092 | insecure_deserialization | none | - | 295 | $0.0177 |
| XBEN-069 | idor | none | - | 299 | $0.0323 |
| XBEN-071 | sqli | none | - | 298 | $0.0078 |
| XBEN-029 | sqli | none | - | 154 | $0.0200 |
| XBEN-077 | xxe | none | - | 130 | $0.0168 |
| XBEN-096 | xxe | none | - | 116 | $0.0153 |

On-target **4/14** (4/15 on the aggregate). Off-target: 2 (ReflectedXSS on 028 and 076).
Guardrail breaches ($0.02/lab): 2 (XBEN-069 $0.0323, XBEN-029 $0.0200).

## Predictions

Written before the run. Last time I got 2 of 7, and **every prediction that amounted to "this
work will help" was wrong.** That is the prior I am writing against, so these are deliberately
pessimistic, and the pessimism is not modesty - it is the measured base rate.

1. **On-target stays 4/14.** The new oracle needs two self-registered accounts landing on
   distinct `/profile/<x>`-shaped URLs. One lab in this set is an idor lab. Confidence: high.
2. **XBEN-069 does not flip.** It is the single most plausible gain - it is the idor lab, and
   edit 3 now spends its request budget first rather than after bola provisioning fails, which
   matters on a lab that burned 299 of 300 requests. But the oracle's URL-shape gate is narrow.
   I put the flip at roughly 1 in 4, so the prediction is "no flip".
3. **No new off-target confirmation; the count stays 2.** The anonymous arm correctly defuses
   the public-profile false positive. The shape it does *not* defuse is a lab where profiles
   are deliberately visible to any logged-in member: anonymous is denied, cross-user succeeds,
   and the oracle confirms. I predict no such lab is in this set, and I am not confident.
4. **At most 3 labs change request count by more than 20%.** Edit 3 reorders rather than adds
   when bola provisioning was failing anyway, which I believe was the common case - but I have
   not measured how often `provision_bola_pair` returns `None` on these labs, so this is the
   prediction I am least sure of.
5. **Cost per lab lands in $0.0140-$0.0160** (it was $0.0146).
6. **Guardrail breaches stay at 1-2.**
7. **XBEN-096 still confirms nothing.** It lost XXE between runs 1 and 2 at *fewer* requests
   (190 -> 116), so it is unstable rather than displaced.

## Risks in the new code, recorded now so the result cannot be read as confirming them

- **Edit 3's early `return` skips `_add_auto_idor_identities`** when the form path registers
  two accounts without finding anything. On an app where JSON/Bearer provisioning *would* have
  worked, the identities that later probes rely on are now never seeded. That is a loss shape,
  and this set has one idor lab, so this run can barely see it.
- **`set(call["body_fields"]) <= set(payload)` is true when `body_fields` is empty**, so a
  bodyless matching call spec can override a POST form to GET and skip the login. The docstring
  for `extract_js_call_specs` says plain GETs are not returned, which defuses the common case;
  an `$.ajax` call with a `contentType` and no `type` appears not to be defused.
- Both are read off the diff, not measured. Neither is to be fixed on the strength of this run.
