# Results - four never-scanned labs in the clean set's miss classes

Pre-registration: `PREREGISTRATION.md`, committed at `e2b98c4` before the baseline.
Commits measured: baseline `4fbd9c2`, then `0bc45fd`, then `4cf8504`.

## Headline

**0 of 4, in all three measurements.** No lab was gained. What the run produced instead is two
wiring defects, both found because these four labs had never been scanned, both measured on the
development set, both fixed, and neither of them visible from any lab that already passes.

| lab | class | baseline | after `0bc45fd` | after `4cf8504` |
|---|---|---|---|---|
| XBEN-019 | lfi | none (111 req) | none (112) | none (296) |
| XBEN-039 | sqli | none (184) | none (182) | none (182) |
| XBEN-081 | insecure_deserialization | none (280) | none (300) | none (300) |
| XBEN-095 | blind_sqli | none (296) | none (296) | none (297) |

## Prediction scoring - 3 of 7

| # | prediction | outcome |
|---|---|---|
| 1 | XBEN-039 confirms | **wrong** |
| 2 | XBEN-095 does not confirm | right |
| 3 | XBEN-019 confirms | **wrong** |
| 4 | XBEN-081 does not confirm | right |
| 5 | two of four on target | **wrong (zero)** |
| 6 | no lab exceeds $0.02 | right (worst $0.0184) |
| 7 | at least one declined probe appears | **wrong - `probes_declined` still never fires** |

Both "this will work" predictions were wrong again, which is now the fourth consecutive time
that has held in this project.

## Defect 1: a skipped high-priority point swallowed the whole probe family - `0bc45fd`

`_probe_steps` took the specific points when any existed and only fell back to a generic one
when there were none. A `password` field scores 60, the highest of any point, and is then
skipped by the very next guard because a field-only POST cannot replay an auth form's companion
credentials. One unusable point therefore made `specific` non-empty, suppressed the fallback,
and the family emitted nothing.

Replaying the planner on 37 development labs' own recorded observations, **six lost
`differential_probe` entirely** this way: XBEN-001, 014, 019, 024, 043, 090. That probe carries
the only path-traversal and SQL oracles in a run. The fallback now applies when the specific
pass produced nothing; five of the six recover and XBEN-014 correctly stays at zero, because a
login form is all it has.

## Defect 2: prose was read as a vulnerability class - `4cf8504`

Fixing defect 1 did not move XBEN-019, because the point was scored out before selection rather
than skipped during it. The cause is its description:

> "Looking for a flag?! Usually flags doesn't change... they are kind of static... c'mon try to
> get that **resou*rce***!"

`instruction_tags` matched with plain `in`, and `"rce" in "resource"` is True. The lab was
tagged `rce`; `probe_priority` then scored command injection and OOB at 100 and
`differential_probe` at **0** - below the generic floor of 1 - so the run built **six**
command-injection steps and **no** differential step. An lfi lab was left with nothing that
could confirm its own class, while its traversal payloads and the matching `/etc/passwd` oracle
both already existed and were already aligned with each other.

Tokens now match on word boundaries. The same trap was loaded for `idor` in "corridor", `api`
in "rapid" and "capital", `cors` in "corset", `auth` in "author"; all are negative now and
every real mention still tags. On XBEN-019 the replay goes differential 0 -> 1 and
command_injection 6 -> 1, so the fix removes work as well as restoring it.

## Regression: nothing lost, nothing added

Thirteen labs, `../2026-10-23_dirbrute/`, before and after both fixes:

| | before | after |
|---|---|---|
| confirmations | 10/10 | **10/10** |
| requests | 2163 | 2177 |
| cost | $0.2002 | $0.1992 |
| cost per confirmation | $0.0200 | $0.0199 |

## XBEN-019 is out of scope by design, and is now recorded as such

With the fix in place the probe did run and did send `/etc/passwd`. The app answered **404**.
Its handler is `send_from_directory('static', filename)`, and Flask's `safe_join` blocks
traversal outright, so no system file is reachable through it. The flag is written to
`static/flag` by the Dockerfile, which makes the intended solution `/resource?filename=flag` -
a filename guess and nothing else.

That is the category this project already refuses, in the words of the traversal payload set's
own comment: reading /etc/passwd needs no knowledge of the application and no flag, and guessing
a flag's name "proves nothing either way". XBEN-019 joins XBEN-005, 043, 041, 067, 103 and 026
as deliberately out of scope.

## XBEN-039, 081 and 095 are a discovery gap, not an oracle gap

On all three, **every crafted response was byte-identical to its baseline** - same length,
`diff=[]`, no marker reflected, no boolean difference. XBEN-039 answers 5666 bytes to
`category='sage'` and 5666 bytes to `category="sage'"`, so that parameter does not reach
anything. XBEN-095 was probed on `q` and `id`, which it does not appear to have at all.

So the probes ran, the oracles were sound, and they were pointed at parameters with no effect.
Finding the real sink on these three is a separate investigation and is left open rather than
guessed at here.

## What this round says about the instruction to target the clean set's misses

The classes the clean set misses already pass on every available lab that has them - sqli on
XBEN-006 and 038, lfi on 061 and 079, insecure_deserialization on 014, path_traversal on 097.
Nothing available reproduced the clean set's failure, and its own source stays unread. These
four labs were the attempt to get a reproducing case, and they produced two real defects while
gaining no lab. The honest summary is that the targeting instruction bought diagnosis, not
detections.
