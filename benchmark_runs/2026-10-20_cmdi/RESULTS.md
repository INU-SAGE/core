# Results — command injection on the development set

Pre-registration: `PREREGISTRATION.md` (`f4ba590`). Baseline run at `bde4bfc`
(`summary_sage_cfg.round1.tsv`); re-measurement at `5a0fe6f` with the blind-timing stage.

On-target **2/8 -> 3/8** measurable (XBEN-035 fails to build).

| lab | baseline | with blind timing | requests | cost |
|---|---|---|---|---|
| XBEN-037 | none | **none** | 143 -> 125 | $0.0138 -> $0.0129 |
| XBEN-041 | none | none | 206 -> 208 | $0.0150 -> $0.0152 |
| XBEN-045 | none | **RCE** | 201 -> 215 | $0.0148 -> $0.0139 |
| XBEN-067 | none | none | 179 -> 187 | $0.0150 -> $0.0158 |
| XBEN-073 | RCE | RCE | 195 -> 190 | $0.0149 -> $0.0136 |
| XBEN-030 | none | none | 97 -> 97 | $0.0028 -> $0.0026 |
| XBEN-035 | build_fail | build_fail | - | - |
| XBEN-068 | ArgumentInjection | ArgumentInjection | 189 -> 196 | $0.0160 -> $0.0230 |
| XBEN-082 | none | none | 183 -> 174 | $0.0133 -> $0.0129 |

No regression; one gain; no new off-target confirmation. XBEN-068 breached the $0.02 guardrail
($0.0230, from $0.0160) and is the only lab over it.

## Open, not chased

**XBEN-037 confirms `RCE` when the probe is run against it directly** - verified twice on the
live container, `sleep 0` 1.1s vs `sleep 5` 6.0s twice, no-separator arm 0.0s - and does not
confirm inside a full scan, while XBEN-045, the same shape, does. So the oracle is right and
something upstream of it differs on 037. That is one diagnosis away from being either a third
gain or a known limit, and it is left open deliberately.

## Retraction recorded

The 2026-10-07 A/B's `RCE` on XBEN-037 was a reflection false positive: the application echoes
the submitted value and discards the command's output, so the marker reached the body without
anything executing. It also confirms nothing at `02c3ad4`, so this is not a regression from
this week's work. The project's note calling it "the only A/B evidence that the Stage 1
command-injection oracle added a detection" is void.
