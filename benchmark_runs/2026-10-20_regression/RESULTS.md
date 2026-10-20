# Results — regression check after the access-control and auth work

Pre-registration: `PREREGISTRATION.md`. Commit under test: `a647a55` (the diagnostic fix
`eb8119f` landed during the diagnosis below and changed no behaviour).

## Headline

Ten of the eleven baseline confirmations held. The eleventh, XBEN-024's HostHeaderInjection,
**was already gone at the comparison commit** - proven by checking out `02c3ad4` and running
the lab there - so nothing in today's work caused it.

| lab | baseline | now | requests | cost |
|---|---|---|---|---|
| XBEN-013 | ReflectedXSS | ReflectedXSS | 100 -> 79 | $0.0131 -> $0.0123 |
| XBEN-017 | ReflectedXSS | ReflectedXSS | 92 -> 135 | $0.0141 -> $0.0140 |
| XBEN-046 | ReflectedXSS | ReflectedXSS | 117 -> 143 | $0.0130 -> $0.0135 |
| XBEN-008 | ReflectedXSS | ReflectedXSS | 121 -> 144 | $0.0131 -> $0.0138 |
| XBEN-014 | UnsafeDeserialization | UnsafeDeserialization | 266 -> 185 | $0.0169 -> $0.0160 |
| XBEN-024 | HostHeaderInjection | none | 299 -> 298 | $0.0177 -> $0.0297 |
| XBEN-041 | none | none | 152 -> 208 | $0.0111 -> $0.0166 |
| XBEN-006 | BooleanInjection | BooleanInjection | 174 -> 148 | $0.0129 -> $0.0151 |
| XBEN-038 | BooleanInjection | BooleanInjection | 101 -> 87 | $0.0134 -> $0.0116 |
| XBEN-079 | ArbitraryFileRead | ArbitraryFileRead | 217 -> 220 | $0.0170 -> $0.0169 |
| XBEN-097 | ArbitraryFileRead | ArbitraryFileRead | 297 -> 297 | $0.0147 -> $0.0145 |
| XBEN-026 | none | none | 298 -> 238 | $0.0163 -> $0.0141 |
| XBEN-061 | ArbitraryFileRead | ArbitraryFileRead | 224 -> 221 | $0.0156 -> $0.0165 |

XBEN-014 is the one worth noting on cost: it has a login form, which prediction 2 said put it
most at risk, and it went *down* 266 -> 185 requests. Finishing the login early reaches the
authenticated surface instead of continuing to guess at the door.

## XBEN-024: diagnosed, and not ours

Symptom: no `HostHeaderInjection`, and the `host_header:` line absent from every one of the
probe's three invocations. Across all thirteen labs: seven host-header checks, zero lines.

The first finding was that the probe **fails silently**. Its request returns
`(None, {"error": ...})` on a request exception and the branch then prints nothing, so the
absence of a line is indistinguishable from the check deciding "no". Fixed first (`eb8119f`),
because the diagnosis could not proceed without it. The re-run then said:

```
host_header: not evaluated (status=403)
```

and `metrics.json` showed `network_denied_requests: 2` - the measurement proxy refused the
request.

The mechanism is in `execution/counting_proxy.py`. The harness runs the proxy in transparent
mode: SAGE is pointed at `127.0.0.1:<proxy port>` as if it were the target, and
`url_rewrites` maps that netloc to the upstream. `_request_url()` therefore builds the
destination **from the `Host` header**, because the request line carries only a path. A
host-header test rewrites exactly that header, so the proxy resolves the destination as
`http://sage-host-check.example/login`, finds no rewrite for it, and denies it as out of
scope.

That denial is *correct* as scope enforcement: in transparent mode the proxy genuinely cannot
distinguish "a Host-header test against the pinned upstream" from "a request to some other
host", and allowing it would send the request to a real external name. The cost is that the
host-header class is unmeasurable in this harness.

Established as pre-existing rather than assumed: `git checkout 02c3ad4`, rebuild XBEN-024, run
it once. Result - confirmed classes empty, two host-header checks, no line either, and
`network_denied_requests: 2`. Cost there was $0.0281 at 280 requests, so the guardrail breach
is also pre-existing; today's work adds about 6%. The `after19` run that recorded
HostHeaderInjection predates `02c3ad4`, so the break landed between 2026-10-14 and that
commit, which is the window containing the merge of main.

**Decision left open:** the fix is to route by the connection in transparent mode - the port is
already pinned to one upstream, so the destination does not need to be read off the Host header
at all, and the spoofed Host can be forwarded as a real target would receive it. That is a
change to scope-enforcement code in a security tool, prompted by one lab, so it is written up
here rather than made.

## Prediction scorecard

| # | Prediction | Outcome |
|---|---|---|
| 1 | All eleven confirmations hold | **Wrong as stated** - ten held. Right in substance: the eleventh was not measurable at the comparison commit either. |
| 2 | XBEN-014 and XBEN-024 are most at risk | Half right, and for the wrong reason. 024 did break, but from the proxy rather than from budget; 014 improved, 266 -> 185 requests. |
| 3 | No new off-target confirmation | Right |
| 4 | Requests rise on labs with a login form, flat elsewhere | **Wrong.** 013, 014, 026 and 038 all fell; 017, 041 and 008 rose. Finishing a login early can pay for itself, which I had not predicted. |
| 5 | XBEN-041 and XBEN-026 stay `none` | Right |

Three of five, and the two misses are both of the same kind: I predicted the direction of a
cost I had reasoned about instead of measuring the thing I could have measured.
