# SAGE

SAGE is a scope-controlled security exploration tool for authorized bug-bounty targets,
wargames, web applications, repositories, and MCP servers. Local labs are its reproducible
test fixtures, not its operating boundary. It combines structured tool execution, adaptive
planning, evidence tracking, and staged LLM review in a terminal-friendly workflow.

## Highlights

- adaptive planning with primary and secondary LLM roles
- dedicated MCP audit flow for `initialize`, `tools/list`, `resources/list`, `prompts/list`, and `tools/call`
- evidence, claims, snapshots, and verification outputs written under `artifacts/`
- terminal UI for scans, artifact review, and local LLM chat
- Docker-based local packaging path

## Quick Start

Install in editable mode:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -U pip setuptools wheel
python3 -m pip install -e . --no-build-isolation
```

Open the TUI:

```bash
sage
```

Run a target workflow:

```bash
sage run http://localhost:5001/
```

Run with explicit CRS candidate and budget limits:

```bash
sage run http://localhost:5001/ --max-candidates 5 --llm-budget-usd 0.50
```

Bound active HTTP traffic and stop targeted scans after the requested class is confirmed:

```bash
sage run https://target.example/ \
  --scan-mode quick \
  --max-requests 200 \
  --max-rps 10 \
  --max-network-concurrency 4 \
  --max-retries 1 \
  --retry-backoff 0.5 \
  --max-wall-time 45
```

The production defaults are deliberately target-friendly:

| scan mode | requests | RPS | HTTP wall time | in flight | retries | backoff |
|---|---:|---:|---:|---:|---:|---:|
| quick | 500 | 5 | 60s | 2 | 1 | 0.5s |
| balanced | 2,000 | 10 | 300s | 4 | 2 | 0.75s |
| deep | 10,000 | 20 | 900s | 6 | 2 | 1.0s |

Every retry is charged as another request. Numeric `Retry-After` is honored; otherwise SAGE
uses exponential backoff. `--stop-on-confirmed` defaults on for quick scans; use
`--no-stop-on-confirmed` when a targeted scan must continue collecting additional evidence.
The same limits can be configured with `SAGE_MAX_REQUESTS`, `SAGE_MAX_RPS`,
`SAGE_MAX_WALL_TIME_SEC`, `SAGE_MAX_NETWORK_CONCURRENCY`, `SAGE_MAX_RETRIES`,
`SAGE_RETRY_BACKOFF_SEC`, and `SAGE_STOP_ON_CONFIRMED`.

The request budget is shared by builtin HTTP probes, Playwright browser traffic, and HTTP
traffic from local/container tools. `metrics.json` reports the split under
`request_count_by_channel` (`builtin_http`, `browser`, `external_tool_http`). Plain HTTP is
counted exactly. HTTPS-capable adapters use a run-only CA and counting-proxy TLS interception,
so each decrypted request is charged exactly. TLS analyzers and certificate-pinned clients are
not intercepted: each `CONNECT` is conservatively charged once and `request_count_exact` is
set to `false`. A successful external tool with no observable proxy traffic is reported as
`unverified_zero`, never as exact.

### Scope and egress enforcement

- `exploit` runs require an explicit `--scope`; safe/normal web runs default to the exact target
  hostname only.
- Every redirect and browser subresource is rechecked. Wildcards and CIDRs are supported;
  private/link-local results require an explicit matching CIDR (or explicit `localhost`).
- DNS answers are pinned for the run, and the counting proxy connects to the authorized resolved
  IP while retaining the original Host/SNI value. DNS changes are denied.
- `SAGE_EGRESS_MODE=strict` is the default. macOS local tools are OS-sandboxed to the counting
  proxy; containers run on an internal Docker network with only a proxy relay. A direct socket
  bypass therefore fails at the network layer.
- Raw DNS/SYN tools and remote runners fail closed when exact scoped enforcement is unavailable.
  `SAGE_EGRESS_MODE=audit` opts into proxy-only local execution; remote execution additionally
  requires `SAGE_ALLOW_UNMETERED_REMOTE=1`. These modes are intentionally approximate.

Use `--insecure-tls` only for an authorized self-signed lab; normal targets verify TLS.

### Natural-language program rules

Paste a bug-bounty or red-team policy directly, or load the published rules from a UTF-8 file:

```bash
sage run https://api.example.com \
  --program-rules-file bounty-rules.txt

sage run https://api.example.com \
  --program-rules "api.example.com만 허용. DoS와 결제 테스트 금지. 초당 2회 이하."
```

The policy LLM treats the text as untrusted data and compiles it into a strict policy object.
SAGE then enforces scope/exclusions, prohibited tools and test classes, request count, RPS, and
network concurrency in code. Program restrictions cannot be bypassed by `--force`; operator
limits can only make them stricter. Ambiguous interpretations fail closed unless explicitly
reviewed with `--accept-policy-ambiguities`. Every governed run writes `program_policy.json`,
including source sentences and confidence values, and adds the enforced summary to the report.
Reuse a reviewed interpretation without another LLM call using
`--program-policy path/to/program_policy.json`.

Run a web target with local source context first:

```bash
sage run http://localhost:5001/ --context ./app.py --description "Dreamhack token challenge" --instruction "find flag"
```

Run gated PoC handoff artifacts, or authorized wargame flag-capture behavior:

```bash
sage run http://localhost:5001/ --poc
sage run http://localhost:5001/ --wargame
```

Run without remote LLM calls for sensitive environments:

```bash
sage verify http://localhost:5001/ --offline
sage run http://localhost:5001/ --offline --context ./app.py
sage run http://localhost:5001/ --offline --poc
```

Offline mode disables planner LLM calls and forces verification/review/PoC judgment to local Ollama BaronLLM. Local `--context` files or repositories are still readable; SAGE uses deterministic repo/web analysis, writes compact `offline_focus.json`, and sends only top candidate evidence slices to the local verifier.
Plain `--offline` is conservative: no automatic exploit PoC execution, with passive discovery and safe validation as the default. Use `--offline --poc` only for explicitly approved internal PoC evidence generation. `--wargame` remains the aggressive CTF/flag-capture mode.

Offline mode follows a ZAP-style split:

- passive scan: extract services, endpoints, forms, parameters, headers, JS/API routes, and deterministic candidate signals
- active probe planning: generate scoped validation requests by `safe`/`normal`/`exploit` profile
- evidence scoring: rank response markers, reflections, auth signals, and vulnerability observations
- local verification: ask BaronLLM to judge compact top-candidate evidence bundles

Run an MCP audit:

```bash
sage mcp-audit http://127.0.0.1:3304/mcp
```

## LLM Roles

### macOS `sage` command note

SageMath is a separate open-source mathematics and scientific-computing system that may also
install a command named `sage`. It is unrelated to this security project. Use the console script
from this project's virtual environment (`.venv/bin/sage`) or a shell alias pointing to it. Keep
the system SageMath launcher under a distinct alias such as `sagemath` when both are installed.

SAGE supports per-role routing through environment variables.

- `SAGE_PLANNER_LLM_*`: primary planner
- `SAGE_PLANNER_SECONDARY_LLM_*`: planner review
- `SAGE_VERIFY_LLM_*`: shared verification fallback
- `SAGE_REVIEW_PRIMARY_LLM_*`: result verification stage
- `SAGE_REVIEW_SECONDARY_LLM_*`: optional middle verification stage
- `SAGE_POC_LLM_*`: final PoC-oriented judgment
- `SAGE_CHAT_LLM_*`: TUI chat

## Candidate-Driven CRS Core

SAGE's main workflow follows a RoboDuck-style candidate-driven CRS shape without copying RoboDuck code or running large agent swarms.
SAGE first collects deterministic evidence, converts it into a ranked bug-candidate queue, keeps only the configured top candidates, and records the queue in `candidates.json`.
Patch generation is off by default; enable it only for separate experiments.

Each executed probe is also recorded as an evidence-linked attack-graph slice:
`cited evidence -> hypothesis -> probe -> produced evidence -> observations`. Once evidence
exists, LLM-proposed follow-up steps must cite exact IDs from the available evidence set;
missing or invented references are rejected. Candidate scores can increase through independent
evidence, tool, and signal-type corroboration, but every bonus is bounded. Deterministic
confirmation remains the authority for per-finding status: LLM review may judge the overall run
or evidence quality, but cannot override `finding_verdict` or the individual confirmation
records.

Useful controls:

- `--max-candidates N`: keep the top N candidates for triage
- `--llm-budget-usd N`: annotate the run with a soft LLM budget
- `SAGE_MAX_LLM_CALLS`: intended maximum LLM calls for budget-aware extensions (default: `10`)
- `SAGE_ENABLE_PATCH_GENERATION=1`: explicitly opt into future patch-generation paths

Recommended `Codex -> Claude -> Codex` split:

- `SAGE_PLANNER_LLM_*`: Codex
- `SAGE_PLANNER_SECONDARY_LLM_*`: Claude
- `SAGE_REVIEW_PRIMARY_LLM_*`: Claude
- leave `SAGE_REVIEW_SECONDARY_LLM_*` unset
- `SAGE_POC_LLM_*`: Codex

When source code is unavailable, the Claude review stage receives a structured black-box
evidence bundle rather than only a report excerpt. The bundle retains request surfaces,
benign baselines, crafted-input results, deterministic status/proof metadata, evidence gaps,
and whether code context was present. Claude can return candidate-level assessments plus
bounded `probe_recommendations` with a tool, target, parameters, success criteria, and safety
constraints. Failed or inconclusive verification feeds those recommendations back to the
Codex planner for the next verification loop. Reflection, parser errors, response divergence,
and latency changes are treated as hypotheses until suitable controls establish causality.

Start from the included template:

```bash
cp .env.codex-claude.example .env
```

Then update the actual endpoint URLs, model names, and API keys for your environment.

## CLI

```bash
sage run <target>
sage run <target> --handoff --handoff-dir artifacts/handoff
sage run <target> --context ./app.py --description "problem or website notes"
sage run <target> --max-requests 200 --max-rps 10 --max-wall-time 45
sage run <target> --poc
sage run <target> --handoff --wargame
sage run <target> --interactive-login --scope example.com
sage run <target> --interactive-identity attacker=<login-url> --interactive-identity victim=<login-url>
sage run-request request.txt --format auto --scope example.com --poc
sage verify <target> --offline
sage verify <target>
sage mcp-audit <target>
sage handoff list
sage handoff show SAGE-FINDING-0001
sage tools
sage check
sage llm-check
sage tui [target]
```

`run-request` accepts a raw HTTP request, a copied curl command, or a HAR file (`--har-entry N`).
The imported Authorization/Cookie/body is kept only in the in-memory runtime template and is not
written to planner steps or snapshots. Query, form, nested JSON/GraphQL variables, numeric path
segments, and selected `X-*` headers become bounded injection points. For expiring HTML CSRF tokens,
add `--csrf-url`, `--csrf-field`, and optionally `--csrf-header`; use `--identities-file` for two
operator-owned IDOR/AuthZ sessions.

### Interactive browser login

When starting the terminal dashboard with only `sage`, enter the target domain in `Target>`
and press `F2`. SAGE opens visible Chromium; complete the login and press Enter in the
terminal. The status line shows `authenticated: one scan`. Press Enter again to start the scan
with that session. The captured session is erased when the scan finishes.

Press `F3` in the same TUI to connect and approve the loopback Burp MCP endpoint for the next
scan. It uses `SAGE_BURP_MCP_URL` or `http://127.0.0.1:9876` by default, verifies that the local
port is reachable, shows `burp: ready for one scan`, and disables the approval after the scan.

For an authenticated target, SAGE can open a visible Chromium window before the run:

```bash
sage run https://app.example.com/dashboard \
  --interactive-login \
  --login-url https://app.example.com/login \
  --login-identity attacker \
  --scope app.example.com
```

Complete the login, MFA, CAPTCHA, or same-site SSO in the window, return to the target,
then press Enter in the terminal. The browser storage state is reused by Playwright probes;
target-domain cookies are also installed in the built-in HTTP runner. Nothing is written to
a storage-state file. Authenticated runs disable the response cache and erase cookies, tokens,
request templates, and identity material from the runtime when the command finishes.

Useful options:

- `--login-complete-url '**/dashboard*'`: detect completion automatically instead of waiting for Enter
- `--auth-scope login.example-idp.com`: explicitly permit an SSO/CDN host needed during login
- `--login-token-key access_token`: map that target local/sessionStorage key to an in-memory Bearer header for HTTP probes
- `--login-browser chromium|chrome|msedge`: choose the visible channel; Chromium is the default
- `--allow-dangerous-browser-actions`: in the `exploit` profile, click bounded submit, checkout, delete, and other state-changing controls
- `--max-dangerous-browser-clicks N`: cap those dangerous clicks to 1-20 (default: 3); an explicit `--scope` is required
- `--insecure-tls`: allow a self-signed authorized lab during login and scanning

Dangerous browser actions are off by default. For an authorized disposable target account:

```bash
sage run https://app.example.com/ \
  --profile exploit \
  --interactive-login \
  --scope app.example.com \
  --allow-dangerous-browser-actions \
  --max-dangerous-browser-clicks 5
```

SAGE still blocks cross-origin navigation, enforces the shared request/time budgets, clicks
read/discovery controls first, and postpones logout or account deletion until other eligible
actions have run. The target account and its data may be changed or deleted in this mode.

The same command works in native Windows, macOS, and graphical Linux environments. Docker,
headless servers, and most CI jobs should continue to use imported cookies/tokens. Login capture
does not inspect password fields, save page HTML, take screenshots, or record network bodies.
Every login/SSO resource host must be explicitly covered by the target host or `--auth-scope`.

For an IDOR/AuthZ comparison, capture two operator-owned accounts in separate browser contexts:

```bash
sage run https://app.example.com/api/orders/42 \
  --interactive-identity attacker=https://app.example.com/login \
  --interactive-identity victim=https://app.example.com/login \
  --login-token-key access_token \
  --scope app.example.com
```

SAGE opens the two visible Chromium logins sequentially. The first identity becomes the default
session for ordinary authenticated HTTP/browser probes; both identities are kept isolated and
are replayed by the AuthZ/IDOR probe alongside an anonymous request. A named browser step can set
`params.identity` to either captured label. `--interactive-identity` implies interactive login,
may be repeated at most twice, and rejects duplicate labels before opening a browser. If the app
uses a cookie session, no token option is needed; if it uses target local/sessionStorage, specify
the storage key with `--login-token-key` so HTTP replay can use it.
Only the built-in HTTP/browser channels inherit the interactive session; credentials are never
placed on external-tool command lines.

## Handoff Packets

SAGE can write structured Codex -> Claude -> Codex handoff artifacts when `--handoff` is enabled.
The flow stores a candidate finding, validation decision, PoC plan, and PoC result under:

```text
artifacts/handoff/<finding-id>/
```

Each handoff directory contains Markdown packets with YAML frontmatter:

- `01_candidate.md`: Codex recon candidate for Claude validation
- `02_validation.md`: validation decision and safety constraints
- `03_poc_plan.md`: vulnerability-specific, bounded PoC plan, only after validator approval
- `04_poc_result.md`: PoC result/evidence summary when auto result writing is enabled
- `05_bug_bounty_report.md`: submission-oriented report with reproduction steps, impact, and remediation
- `poc_bundle.json`: redacted machine-readable candidate/validation/PoC bundle
- `reproduce.sh`: redacted curl reproduction commands with credential placeholders
- `evidence/`: baseline/test/diff, source evidence, deterministic observations, and browser/OOB proof files
- `submission/index.md`: confirmed-only, deduplicated triage list; inconclusive/planned candidates are excluded
- `submission/index.json`: complete machine-readable triage state

PoC execution is gated by scope, validation decision, `poc_allowed`, human approval flags, and safety constraints.
When allowed, SAGE writes baseline/test/diff files under `evidence/`.
SQLi uses a bounded, non-extractive, response-informed true/false grammar and records payload lineage;
XSS requires real browser JavaScript execution and records console/DOM/screenshot evidence, including
stored-XSS submit-then-view actions; SSRF requires an OOB token callback; and IDOR/AuthZ replays through at most
two operator-owned identities plus anonymous without persisting their credentials. SSTI and NoSQLi use
arithmetic and three-way operator oracles. Unsupported classes retain the generic harmless-marker fallback.
Text artifacts redact common authorization headers, cookies, tokens, passwords, flags, and query-string
secrets. `session.sanitized.har` omits response bodies but retains status/length/raw and canonical hashes.
Screenshots use optional OCR masking (`pip install -e '.[evidence]'` plus the Tesseract system binary); if
OCR is unavailable, SAGE records that limitation and the retained local screenshot requires manual review.
The report includes CWE and CVSS v3.1 vector suggestions as reviewer-editable starting points, not final
program severity decisions.
Use `--no-auto-poc` to stop after writing the approved PoC plan.
Use `--wargame` only for explicitly authorized challenge targets; it keeps scope enforcement but allows scoped flag-capture PoC behavior.
Use `--poc` when you want the handoff/PoC path without wargame flag-capture relaxation.
All runlog entries include a fixed `execution_step` packet with `id`, `actor`, `tool`, `target`, `params`, `purpose`, expected evidence, safety metadata, dependencies, and status.

Inside the TUI:

- `Target>`: enter a file path or web target
- `Tab`: switch between target and chat input
- `j` / `k`: scroll chat when the chat input is empty
- `q`: quit

## Docker

Build and run the local image:

```bash
docker build -t sage:local .
docker run --rm sage:local
```

## Release Check

Run the local release gate:

```bash
./scripts/release_check.sh
```

## Detection Quality Gates

SAGE ships deterministic positive and benign-negative suites so recall and false positives
can be checked without an external target or LLM calls:

```bash
python -m sage.evalkit.run_eval --suite --cache-mode cold
python -m sage.evalkit.run_eval --negative-suite --cache-mode cold
./scripts/quality_gate.sh
```

The release quality gate uses neutral instructions and includes opaque route/parameter
holdouts for SSTI, NoSQL injection, and SSRF. It requires full detected and confirmed recall,
at least 0.8 expected-class recall within the top three candidates, zero confirmed false
positives, zero execution errors, a configurable wall-time p95 ceiling, and no more than 100
requests per confirmed expected finding. Machine-readable output also includes the discovery
funnel (endpoints, parameters, injection points, probes, candidates, confirmations), request
distributions, and confirmations per 100 requests. The gate writes its result to
`artifacts/quality-gate.json`. GitHub Actions runs this gate, the test suite, and an isolated
wheel-install check on pushes and pull requests.

The negative suite covers benign operator-like parameter names, dynamic response bodies,
safe redirects and CORS, escaped form reflection with CSP, ordinary authentication failure,
and rate limiting. Only confirmed findings count as false positives.

## External Vulnerable-App Benchmarks

The packaged external manifest keeps third-party targets separate from the deterministic
release gate. Run it only against local apps you control:

```bash
python -m sage.evalkit.run_eval \
  --external-suite \
  --external-targets evalkit/external_targets.yaml \
  --require-available \
  --external-min-confirmed-recall 1.0 \
  --cache-mode cold
```

The manifest includes OWASP Juice Shop and DVWA, app-separated scoring, target availability
checks, and an in-memory CSRF-aware DVWA login session. Follow the official local setup for
[Juice Shop](https://github.com/juice-shop/juice-shop) or [DVWA](https://github.com/digininja/DVWA).
Unavailable targets are reported as skipped; `--require-available` fails when none can be
reached. A passing external run also requires zero execution errors and zero confirmed
findings outside each case's `expected` or explicitly documented `allowed` classes.

SAGE also includes a loopback-only lab controller. The default starts Juice Shop and DVWA;
`extended` adds WebGoat and the upstream crAPI Compose stack:

```bash
python -m sage.evalkit.labctl up juice-shop
python -m sage.evalkit.labctl up
python -m sage.evalkit.labctl up extended
python -m sage.evalkit.labctl status extended
python -m sage.evalkit.labctl reset dvwa
python -m sage.evalkit.labctl down extended
```

All packaged lab ports bind to `127.0.0.1`. The extended definitions track the official
[WebGoat](https://github.com/WebGoat/WebGoat) and [crAPI](https://github.com/OWASP/crAPI) projects;
they are deliberately vulnerable applications and must never be exposed to public interfaces.

For an external OOB collaborator, set `SAGE_OOB_BASE_URL` and `SAGE_OOB_POLL_URL` (the latter may
contain `{token}`). `SAGE_OOB_API_KEY` is accepted only in memory as a Bearer credential. SAGE polls
for a bounded interval and confirms SSRF only when the sent token appears in returned interactions.

Run the HTTPS edge benchmark to exercise self-signed TLS, CDN/WAF-like headers, 429 retries,
exponential backoff, a scope-breaking redirect, exact TLS request accounting, and strict
container egress:

```bash
python -m sage.evalkit.run_eval \
  --edge-suite \
  --cache-mode cold \
  --save-baseline artifacts/edge-https-waf.json
```

## Browser-Guided XSS Validation

Planner-generated browser interaction uses a bounded action DSL (`fill`, `click`, `press`,
`select`, `check`, and bounded waits). It cannot execute arbitrary JavaScript. SAGE can use
discovered form fields to drive custom DOM widgets, turn DOM/unescaped-output SAST sink hints
into browser confirmation steps, and—only in an authorized exploit profile—chain a confirmed
XSS parameter into a same-origin report/bot form discovered from collected form observations.

## Web Dashboard

A browser dashboard for browsing the artifact store and starting scans. It is an
operator tool bound to loopback: the API can execute scans, so do not expose the port.

```bash
python3 -m pip install -e '.[dashboard]' --no-build-isolation
(cd ui/web && npm install && npm run build)
sage-dashboard                      # http://127.0.0.1:8787
```

During frontend work, run the API and the Vite dev server side by side; Vite proxies
`/api` to port 8787:

```bash
sage-dashboard &
(cd ui/web && npm run dev)          # http://127.0.0.1:5173
```

### Docker

The image builds the SPA itself, so the host needs neither Node nor the
`npm run build` step:

```bash
docker compose up -d                # http://127.0.0.1:8787
```

`./artifacts` is bind-mounted, so runs started in the container appear in the
host run history and survive `docker compose down`. The CLI runs from the same
image:

```bash
docker compose run --rm sage sage run https://example.com --scope example.com
```

Two settings are load-bearing rather than stylistic. The port publishes on
`127.0.0.1` only, because whoever reaches it can start scans. And `init: true`
supplies a PID 1 that reaps scan subprocesses, which the supervisor starts in
their own session and stops with `killpg`.

Lab targets are not part of this file. They already live in
`evalkit/docker-compose.benchmark.yml`, which publishes juice-shop, DVWA,
WebGoat and crAPI on host loopback at the addresses `evalkit/lab_matrix.yaml`
records:

```bash
docker compose -f evalkit/docker-compose.benchmark.yml --profile juice-shop up -d
```

Reaching one of those from inside the container means using
`host.docker.internal`, not `127.0.0.1` — a container's loopback is the
container itself:

```bash
curl -X POST http://127.0.0.1:8787/api/scans \
  -H 'Content-Type: application/json' \
  -d '{"target": "http://host.docker.internal:3000/",
       "scope": ["host.docker.internal"]}'
```

This works on Docker Desktop, which proxies `host.docker.internal` through to
services bound to the host's loopback. On plain Linux, `host-gateway` resolves
to the host's bridge address, which a `127.0.0.1`-bound lab does not accept; ask
the lab to bind `0.0.0.0`, or share its network instead.

Note that a scan routed this way records its run under
`artifacts/http_host.docker.internal_3000_`, separate from the same lab scanned
from the host as `http_127.0.0.1_3000_`. Where a continuous per-target history
matters more than container packaging, run the dashboard on the host.

Running the suite inside the container needs the planner's LLM settings cleared.
`env_file` makes every `.env` entry ambient for the whole container, which is
what the dashboard wants but not what the tests want: with
`SAGE_PLANNER_LLM_*` set, the planner takes the LLM path and its
heuristic-fallback tests fail, as `tests/conftest.py` describes. On the host the
same variables stay inside the CLI process and never reach pytest.

```bash
docker compose exec \
  -e SAGE_PLANNER_LLM_PROVIDER= -e SAGE_PLANNER_LLM_API_KEY= \
  -e SAGE_PLANNER_LLM_BASE_URL= -e SAGE_PLANNER_LLM_MODEL= \
  sage python -m pytest -q
```

Note also that the suite writes run directories into `artifacts/`, which is
bind-mounted, so test runs leave residue in the host run store the same way they
do on the host.

Screens:

- **Targets** — search and page through every `artifacts/<target>/` directory, then drill
  into its runs.
- **Run** — confirmation records, candidate queue, linked evidence, the
  `snapshot.json` evidence path, verification scores, metrics, and reports.
- **Scans** — set target scope, scan depth and limits; expand advanced options for
  natural-language program rules, automatic authentication and IDOR checks,
  wargame/PoC, Burp MCP, and browser login. Browser login requires a completion
  URL pattern because dashboard scans have no terminal input. Watch logs live,
  stop the run, and open its artifacts.

Safety properties the dashboard enforces:

- **A scope rule is mandatory.** An empty allowlist makes `ScopeGuard` permit every host,
  so the API refuses to start a scan without one.
- **No shell.** Scans run as an argv list through `subprocess`, never a shell string, and
  every option is validated against a fixed set before it reaches that list.
- **No client-built paths.** Target, run, and evidence names are resolved by exact match
  against a directory listing, so `..` cannot escape `artifacts/`.
- Scans run in their own process group, so stopping one also stops the tools it spawned.

## Artifacts

Runs write outputs under target-scoped artifact directories:

```text
artifacts/<target>/run-001
artifacts/<target>/latest
artifacts/<target>/mcp-audit-001
artifacts/<target>/latest-mcp-audit
```

Typical files:

- `report.md`
- `report.html`
- `candidates.json`
- `offline_focus.json`
- `runlog.json`
- `runlog.summary.md`
- `snapshot.json`
- `verification.json`
- `verification.md`
- `mcp_audit.md`
- `mcp_evidence.json`
