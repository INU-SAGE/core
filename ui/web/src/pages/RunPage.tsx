import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type Candidate, type Confirmation, type Finding, type RunDetail } from "../api";
import ProofLadder from "../ProofLadder";
import EvidenceRecord from "../EvidenceRecord";
import ReportView from "../ReportView";
import {
  Alarm, Blank, Mark, Record, State, Strip,
  TIER_MEANING, fmtDuration, fmtNum, isTier, type Tier,
} from "../util";

type TabId = "claims" | "queue" | "evidence" | "review" | "facts" | "report";

export default function RunPage() {
  const { target = "", run = "" } = useParams();
  const decoded = decodeURIComponent(target);
  const [detail, setDetail] = useState<RunDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [tab, setTab] = useState<TabId>("claims");

  useEffect(() => {
    let active = true;
    api.run(decoded, run)
      .then((result) => active && (setDetail(result), setError(null)))
      .catch((err) => active && setError(err));
    return () => { active = false; };
  }, [decoded, run]);

  const verification = detail?.documents.verification ?? null;
  const confirmations: Confirmation[] = Array.isArray(verification?.confirmations)
    ? verification!.confirmations
    : [];
  const counts = {
    confirmed: verification?.confirmation_summary?.confirmed ?? 0,
    likely: verification?.confirmation_summary?.likely ?? 0,
    suspected: verification?.confirmation_summary?.suspected ?? 0,
  } as Record<Tier, number>;
  const candidates = detail?.documents.candidates?.candidates ?? [];

  return (
    <>
      <div className="masthead">
        <h1>{run}</h1>
        <div className="subject">{detail?.summary.url ?? decoded}</div>
        <div style={{ marginTop: 7 }}>
          <Link to={`/targets/${encodeURIComponent(decoded)}`} className="backlink">
            All runs for this target
          </Link>
        </div>
      </div>

      <Alarm error={error} />
      {!detail && !error && <p className="quiet">Loading run</p>}

      {detail && (
        <>
          <ProofLadder counts={counts} />

          <Strip<TabId>
            active={tab}
            onSelect={setTab}
            tabs={[
              { id: "claims", label: "Claims", count: confirmations.length },
              { id: "queue", label: "Candidates", count: candidates.length },
              { id: "evidence", label: "Evidence", count: detail.findings.length },
              { id: "review", label: "Review" },
              { id: "facts", label: "Run facts" },
              { id: "report", label: "Report" },
            ]}
          />

          {tab === "claims" && <Claims confirmations={confirmations} />}
          {tab === "queue" && <Queue candidates={candidates} />}
          {tab === "evidence" && <Evidence target={decoded} run={run} findings={detail.findings} />}
          {tab === "review" && <Review data={verification} />}
          {tab === "facts" && <Facts metrics={detail.documents.metrics} summary={detail.summary} />}
          {tab === "report" && <Report target={decoded} run={run} />}
        </>
      )}
    </>
  );
}

function Claims({ confirmations }: { confirmations: Confirmation[] }) {
  if (confirmations.length === 0) {
    return (
      <Blank title="No confirmed claims.">
        No observation met a deterministic confirmation rule. The candidates tab shows what was explored.
      </Blank>
    );
  }
  const allDeterministic = confirmations.every((claim) => claim.llm_overridable === false);

  return (
    <>
      {allDeterministic && (
        <p className="quiet" style={{ marginTop: 0 }}>
          Every verdict below came from a deterministic rule. An LLM review can judge the run as a whole but cannot change these.
        </p>
      )}
      <div className="ledger">
      {confirmations.map((claim, index) => {
        const tier: Tier = isTier(claim.status) ? claim.status : "suspected";
        return (
          <div className="ledger-row" key={`${claim.vuln_class}-${index}`}>
            <div className="ledger-head">
              <Mark tier={tier} />
              <span className="ledger-title">{claim.vuln_class}</span>
              <State value={claim.status} />
              {claim.severity && <span className="quiet">{claim.severity}</span>}
              <span className="ledger-score">{claim.confidence?.toFixed(2)}</span>
            </div>

            <p className="ledger-note">{claim.rationale || TIER_MEANING[tier]}</p>

            {claim.surface && (
              <div className="ledger-trace">
                {claim.method ? `${claim.method} ` : ""}
                {claim.surface}
                {claim.parameter ? `  parameter ${claim.parameter}` : ""}
              </div>
            )}

            {(claim.signals?.length > 0 || claim.evidence_ids?.length > 0) && (
              <div className="ledger-trace">
                {[...(claim.signals ?? []), ...(claim.evidence_ids ?? [])].map((token) => (
                  // An evidence id is looked up by eye against the artifact tree, so it
                  // must not break across lines at its hyphens.
                  <span className="token" key={token}>{token}</span>
                ))}
              </div>
            )}

          </div>
        );
      })}
      </div>
    </>
  );
}

function Queue({ candidates }: { candidates: Candidate[] }) {
  if (candidates.length === 0) return <Blank title="No candidates." />;
  return (
    <>
      <p className="quiet" style={{ marginTop: 0 }}>
        What the engine pulled from evidence and ranked for investigation. Separate from whether anything was confirmed.
      </p>
      <div className="scroll-x">
        <table className="sheet">
          <thead>
            <tr>
              <th>Class</th>
              <th className="num">Score</th>
              <th>Summary</th>
              <th>Found by</th>
            </tr>
          </thead>
          <tbody>
            {candidates.map((candidate) => (
              <tr key={candidate.candidate_id}>
                <td>{candidate.vuln_class}</td>
                <td className="num machine">{candidate.score.toFixed(3)}</td>
                <td>
                  <div>{candidate.summary}</div>
                  <div className="machine clip" style={{ color: "var(--muted)", marginTop: 2 }}>
                    {candidate.surface}
                  </div>
                  {candidate.missing?.length > 0 && (
                    <div className="ledger-gap">Missing evidence: {candidate.missing.join(", ")}</div>
                  )}
                </td>
                <td className="machine" style={{ color: "var(--muted)" }}>
                  {(candidate.source_tools ?? []).join(", ") || "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

function Evidence({ target, run, findings }: { target: string; run: string; findings: Finding[] }) {
  const first = findings.find((item) => item.evidence_files.length > 0);
  const [selected, setSelected] = useState<{ finding: string; file: string } | null>(
    first ? { finding: first.finding_id, file: first.evidence_files[0] } : null,
  );
  const [record, setRecord] = useState<Record<string, any> | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!selected) return;
    let active = true;
    setRecord(null);
    api.evidence(target, run, selected.finding, selected.file)
      .then((result) => active && (setRecord(result), setError(null)))
      .catch((err) => active && setError(err));
    return () => { active = false; };
  }, [target, run, selected]);

  if (findings.length === 0) {
    return <Blank title="No stored evidence.">This run did not write a findings directory.</Blank>;
  }

  // Every finding on a single-surface run repeats the same URL; state it once instead.
  const surfaces = new Set(
    findings.map((item) => (item.candidate as Candidate)?.surface).filter(Boolean),
  );
  const sharedSurface = surfaces.size <= 1 ? ([...surfaces][0] ?? null) : null;

  return (
    <div className="pair detail-led">
      <div>
        {sharedSurface && <div className="shared-surface">{sharedSurface}</div>}
        <div className="ledger">
          {findings.map((finding) => {
            const candidate = finding.candidate as Candidate;
            const open = selected?.finding === finding.finding_id;
            return (
              <div className={`ledger-row${open ? " open" : ""}`} key={finding.finding_id}>
                <div className="ledger-head">
                  <span className="ledger-title">{candidate?.vuln_class ?? "Unclassified"}</span>
                  {candidate?.score != null && (
                    <span className="ledger-score">{candidate.score.toFixed(3)}</span>
                  )}
                </div>
                <p className="ledger-note">{candidate?.summary ?? finding.finding_id}</p>
                {!sharedSurface && candidate?.surface && (
                  <div className="ledger-trace">{candidate.surface}</div>
                )}
                <div className="trail">
                  {finding.evidence_files.map((file) => (
                    <button
                      key={file}
                      className="act small"
                      aria-pressed={open && selected?.file === file}
                      onClick={() => setSelected({ finding: finding.finding_id, file })}
                    >
                      {file.replace(/^\d+_/, "").replace(/\.json$/, "")}
                    </button>
                  ))}
                  {finding.evidence_files.length === 0 && (
                    <span className="quiet">No evidence file</span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      <div>
        <Alarm error={error} />
        {!selected && <p className="quiet">Pick an evidence file on the left.</p>}
        {selected && !record && !error && <p className="quiet">Loading</p>}
        {record && <EvidenceRecord record={record} />}
      </div>
    </div>
  );
}

function Review({ data }: { data: Record<string, any> | null }) {
  if (!data) return <Blank title="No verification record." />;
  const dimensions: Record<string, number> = data.dimension_scores ?? {};

  return (
    <div className="pair">
      <div>
        <p style={{ marginTop: 0 }}>{data.reason}</p>
        <div className="foot-facts">
          <span>verdict {data.verdict ?? "—"}</span>
          <span>score {data.final_score ?? "—"}</span>
          <span>judge {data.judge_mode ?? "—"}</span>
        </div>

        {Object.keys(dimensions).length > 0 && (
          <>
            <h2>Scores by dimension</h2>
            {Object.entries(dimensions).map(([name, value]) => (
              <div className="meter" key={name}>
                <span className="meter-name">{name}</span>
                <span className="meter-track">
                  <span style={{ width: `${Math.min(100, Math.max(0, Number(value)))}%` }} />
                </span>
                <span className="meter-value">{value}</span>
              </div>
            ))}
          </>
        )}

        {Array.isArray(data.next_actions) && data.next_actions.length > 0 && (
          <>
            <h2>What to do next</h2>
            <ul>{data.next_actions.map((item: string, i: number) => <li key={i}>{item}</li>)}</ul>
          </>
        )}

        {data.llm_error && (
          <div className="aside" style={{ marginTop: 18 }}>
No LLM was reachable, so this run was judged heuristically.
            <div className="machine" style={{ marginTop: 5 }}>
              {String(data.llm_error).slice(0, 220)}
            </div>
          </div>
        )}
      </div>

      <div>
        <h2>Strengths and risks</h2>
        {Array.isArray(data.strengths) && data.strengths.length > 0 && (
          <ul>{data.strengths.map((item: string, i: number) => <li key={i}>{item}</li>)}</ul>
        )}
        {Array.isArray(data.risks) && data.risks.length > 0 && (
          <ul>{data.risks.map((item: string, i: number) => <li key={i}>{item}</li>)}</ul>
        )}
      </div>
    </div>
  );
}

function Facts({ metrics, summary }: { metrics: Record<string, any> | null; summary: RunDetail["summary"] }) {
  const m = metrics ?? {};
  // A run only records what it actually did; printing an em dash for the rest is noise.
  const has = (value: unknown) => value != null && value !== "";
  const groups: { heading: string; rows: [string, string][] }[] = [
    {
      heading: "Sent to the target",
      rows: [
        ["HTTP requests", fmtNum(summary.http_requests)],
        ...(has(m.http_response_bytes) ? [["Response bytes", fmtNum(m.http_response_bytes)]] as [string, string][] : []),
        ...(has(m.network_denied_requests) ? [["Blocked as out of scope", fmtNum(m.network_denied_requests)]] as [string, string][] : []),
        ...(has(m.network_connect_tunnels) ? [["Proxy tunnels", fmtNum(m.network_connect_tunnels)]] as [string, string][] : []),
      ],
    },
    {
      heading: "What the engine did",
      rows: [
        ["Steps completed", fmtNum(m.steps_completed)],
        ...(has(m.failed_steps) ? [["Steps failed", fmtNum(m.failed_steps)]] as [string, string][] : []),
        ...(has(m.steps_pruned) ? [["Steps pruned", fmtNum(m.steps_pruned)]] as [string, string][] : []),
        ...(has(m.analysis_count) ? [["Analysis passes", fmtNum(m.analysis_count)]] as [string, string][] : []),
      ],
    },
    {
      heading: "Time spent",
      rows: [
        ["Total", fmtDuration(summary.total_run_ms)],
        ...(has(m.runner_ms) ? [["Running tools", fmtDuration(m.runner_ms)]] as [string, string][] : []),
        ...(has(m.planner_ms) ? [["Planning", fmtDuration(m.planner_ms)]] as [string, string][] : []),
        ...(has(m.queue_wait_ms) ? [["Queue wait", fmtDuration(m.queue_wait_ms)]] as [string, string][] : []),
      ],
    },
    {
      heading: "LLM",
      rows: [
        ["Calls used", `${fmtNum(m.llm?.used_calls)} / ${fmtNum(m.llm?.max_calls)}`],
        ...(has(m.llm?.remaining_calls) ? [["Calls left", fmtNum(m.llm?.remaining_calls)]] as [string, string][] : []),
        ...(has(m.llm_usage?.input_tokens) ? [["Input tokens", fmtNum(m.llm_usage?.input_tokens)]] as [string, string][] : []),
        ...(has(m.llm_usage?.output_tokens) ? [["Output tokens", fmtNum(m.llm_usage?.output_tokens)]] as [string, string][] : []),
      ],
    },
  ];

  return (
    <>
      {groups.filter((group) => group.rows.length > 0).map((group) => (
        <section key={group.heading} className="fact-group">
          <h3>{group.heading}</h3>
          <dl className="facts">
            {group.rows.map(([name, value]) => (
              <div key={name}>
                <dt>{name}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
        </section>
      ))}
      <details className="raw" style={{ marginTop: 24 }}>
        <summary>Raw metrics JSON</summary>
        <Record value={metrics} />
      </details>
    </>
  );
}

const DOCS = [
  { id: "report_md", label: "Report" },
  { id: "verification_md", label: "Verification" },
  { id: "runlog_summary", label: "Run log" },
];

function Report({ target, run }: { target: string; run: string }) {
  const [name, setName] = useState("report_md");
  // Reports are stored in English; the server renders them in Korean on request.
  const [lang, setLang] = useState<"ko" | "en">("ko");
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    let active = true;
    setText(null);
    api.runText(target, run, name, lang)
      .then((result) => active && (setText(result), setError(null)))
      .catch((err) => active && setError(err));
    return () => { active = false; };
  }, [target, run, name, lang]);

  return (
    <>
      <div className="bar-row">
        {DOCS.map((doc) => (
          <button
            key={doc.id}
            className="act small"
            aria-pressed={name === doc.id}
            style={name === doc.id ? { borderColor: "var(--ink)" } : undefined}
            onClick={() => setName(doc.id)}
          >
            {doc.label}
          </button>
        ))}
        <button className="act small push" onClick={() => setLang(lang === "ko" ? "en" : "ko")}>
          {lang === "ko" ? "Show original English" : "한국어로 보기"}
        </button>
      </div>
      <Alarm error={error} />
      {text === null && !error ? <p className="quiet">Loading</p> : <ReportView markdown={text ?? ""} />}
    </>
  );
}
