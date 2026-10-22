import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type Candidate, type Confirmation, type Finding, type RunDetail } from "../api";
import EvidenceRecord from "../EvidenceRecord";
import ReportView from "../ReportView";
import GraphView from "../GraphView";
import ProofLadder from "../ProofLadder";
import {
  Alarm, Blank, Mark, Record, State, Strip,
  TIER_MEANING, fmtDuration, fmtNum, isTier, type Tier,
} from "../util";

type TabId = "result" | "report" | "evidence" | "queue" | "graph" | "review" | "facts";

export default function RunPage() {
  const { target = "", run = "" } = useParams();
  const decoded = decodeURIComponent(target);
  const [detail, setDetail] = useState<RunDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [tab, setTab] = useState<TabId>("result");
  const [evidenceId, setEvidenceId] = useState("");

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
        <Link to={`/targets/${encodeURIComponent(decoded)}`} className="backlink">← 실행 기록</Link>
        <span className="eyebrow">03 / FINDINGS & REPORT</span>
        <h1>점검 결과</h1>
        <div className="subject">{detail?.summary.url ?? decoded}</div>
      </div>

      <Alarm error={error} />
      {!detail && !error && <p className="quiet">실행 결과를 불러오는 중…</p>}

      {detail && (
        <>
          <div className="result-hero">
            <div><span>실행 ID</span><strong className="machine">{run}</strong></div>
            <div><span>확인된 취약점</span><strong>{counts.confirmed.toLocaleString()}</strong></div>
            <div><span>검토할 후보</span><strong>{candidates.length.toLocaleString()}</strong></div>
            <div><span>HTTP 요청</span><strong>{fmtNum(detail.summary.http_requests)}</strong></div>
          </div>
          <Strip<TabId>
            active={tab}
            onSelect={setTab}
            tabs={[
              { id: "result", label: "검증 결과", count: counts.confirmed },
              { id: "report", label: "최종 보고서" },
              { id: "evidence", label: "증거", count: detail.findings.length },
              { id: "queue", label: "후보", count: candidates.length },
              { id: "graph", label: "흐름" },
              { id: "review", label: "검토" },
              { id: "facts", label: "수치" },
            ]}
          />

          {tab === "result" && <section className="result-summary"><ProofLadder counts={counts} /><div className="section-heading"><h2>취약점 판정</h2><span className="quiet">각 항목의 근거에서 증거로 이동할 수 있습니다.</span></div><Claims confirmations={confirmations} onEvidence={(id) => { setEvidenceId(id); setTab("evidence"); }} /></section>}
          {tab === "report" && <section className="report-page print-report"><Report target={decoded} run={run} /></section>}
          {tab === "queue" && <Queue candidates={candidates} />}
          {tab === "evidence" && <Evidence target={decoded} run={run} findings={detail.findings} focusId={evidenceId} />}
          {tab === "graph" && <GraphView target={decoded} run={run} />}
          {tab === "review" && <Review data={verification} />}
          {tab === "facts" && <Facts metrics={detail.documents.metrics} summary={detail.summary} />}
        </>
      )}
    </>
  );
}

function Claims({ confirmations, onEvidence }: { confirmations: Confirmation[]; onEvidence: (id: string) => void }) {
  if (confirmations.length === 0) {
    return (
      <Blank title="판정이 없습니다." />
    );
  }
  return (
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
            </div>

            <div className="claim-reason"><span>{tier === "confirmed" ? "확정 근거" : "판정 근거"}</span><p>{claim.rationale || TIER_MEANING[tier]}</p></div>

            {claim.surface && (
              <div className="ledger-trace">
                {claim.method ? `${claim.method} ` : ""}
                {claim.surface}
                {claim.parameter ? `  매개변수 ${claim.parameter}` : ""}
              </div>
            )}

            {claim.signals?.length > 0 && (
              <div className="ledger-trace">
                {(claim.signals ?? []).map((token) => <span className="token" key={token}>{token}</span>)}
              </div>
            )}
            {(claim.evidence_ids ?? []).length > 0 && <div className="trail">
              {claim.evidence_ids.map((id) => <button className="act small" key={id} onClick={() => onEvidence(id)}>증거 {id}</button>)}
            </div>}

          </div>
        );
      })}
    </div>
  );
}

function Queue({ candidates }: { candidates: Candidate[] }) {
  if (candidates.length === 0) return <Blank title="후보가 없습니다." />;
  return (
    <>
      <div className="scroll-x">
        <table className="sheet">
          <thead>
            <tr>
              <th>유형</th>
              <th className="num">점수</th>
              <th>내용</th>
              <th>수집 도구</th>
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
                    <div className="ledger-gap">부족한 증거: {candidate.missing.join(", ")}</div>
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

function Evidence({ target, run, findings, focusId }: { target: string; run: string; findings: Finding[]; focusId: string }) {
  const first = findings.find((item) => item.evidence_files.some((file) => file.includes(focusId))) ?? findings.find((item) => item.evidence_files.length > 0);
  const [selected, setSelected] = useState<{ finding: string; file: string } | null>(
    first ? { finding: first.finding_id, file: first.evidence_files.find((file) => file.includes(focusId)) ?? first.evidence_files[0] } : null,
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
    return <Blank title="저장된 증거가 없습니다.">이 실행에는 findings 디렉터리가 생성되지 않았습니다.</Blank>;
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
                    <span className="quiet">증거 파일 없음</span>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </div>

      <div>
        <Alarm error={error} />
        {!selected && <p className="quiet">왼쪽에서 증거 파일을 선택하세요.</p>}
        {selected && !record && !error && <p className="quiet">증거를 불러오는 중…</p>}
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
          <span>종합 판정 {data.verdict ?? "—"}</span>
          <span>점수 {data.final_score ?? "—"}</span>
          <span>검토 방식 {data.judge_mode ?? "—"}</span>
        </div>

        {Object.keys(dimensions).length > 0 && (
          <>
            <h2>평가 항목별 점수</h2>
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
            <h2>다음 조치</h2>
            <ul>{data.next_actions.map((item: string, i: number) => <li key={i}>{item}</li>)}</ul>
          </>
        )}

        {data.llm_error && (
          <div className="aside" style={{ marginTop: 18 }}>
LLM에 연결하지 못해 이 실행은 휴리스틱으로 검토했습니다.
            <div className="machine" style={{ marginTop: 5 }}>
              {String(data.llm_error).slice(0, 220)}
            </div>
          </div>
        )}
      </div>

      <div>
        <h2>강점과 위험</h2>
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
      heading: "대상으로 보낸 요청",
      rows: [
        ["HTTP 요청", fmtNum(summary.http_requests)],
        ...(has(m.http_response_bytes) ? [["응답 바이트", fmtNum(m.http_response_bytes)]] as [string, string][] : []),
        ...(has(m.network_denied_requests) ? [["범위 밖 차단", fmtNum(m.network_denied_requests)]] as [string, string][] : []),
        ...(has(m.network_connect_tunnels) ? [["프록시 터널", fmtNum(m.network_connect_tunnels)]] as [string, string][] : []),
      ],
    },
    {
      heading: "엔진 작업",
      rows: [
        ["완료된 단계", fmtNum(m.steps_completed)],
        ...(has(m.failed_steps) ? [["실패한 단계", fmtNum(m.failed_steps)]] as [string, string][] : []),
        ...(has(m.steps_pruned) ? [["제외한 단계", fmtNum(m.steps_pruned)]] as [string, string][] : []),
        ...(has(m.analysis_count) ? [["분석 횟수", fmtNum(m.analysis_count)]] as [string, string][] : []),
      ],
    },
    {
      heading: "소요 시간",
      rows: [
        ["전체", fmtDuration(summary.total_run_ms)],
        ...(has(m.runner_ms) ? [["도구 실행", fmtDuration(m.runner_ms)]] as [string, string][] : []),
        ...(has(m.planner_ms) ? [["계획", fmtDuration(m.planner_ms)]] as [string, string][] : []),
        ...(has(m.queue_wait_ms) ? [["대기", fmtDuration(m.queue_wait_ms)]] as [string, string][] : []),
      ],
    },
    {
      heading: "LLM",
      rows: [
        ["호출 수", `${fmtNum(m.llm?.used_calls)} / ${fmtNum(m.llm?.max_calls)}`],
        ...(has(m.llm?.remaining_calls) ? [["남은 호출", fmtNum(m.llm?.remaining_calls)]] as [string, string][] : []),
        ...(has(m.llm_usage?.input_tokens) ? [["입력 토큰", fmtNum(m.llm_usage?.input_tokens)]] as [string, string][] : []),
        ...(has(m.llm_usage?.output_tokens) ? [["출력 토큰", fmtNum(m.llm_usage?.output_tokens)]] as [string, string][] : []),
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
        <summary>원본 수치 JSON</summary>
        <Record value={metrics} />
      </details>
    </>
  );
}

const DOCS = [
  { id: "report_md", label: "보고서" },
  { id: "verification_md", label: "검증" },
  { id: "runlog_summary", label: "실행 로그" },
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
      <div className="report-toolbar">
        <div><span className="eyebrow">SAGE / DOCUMENT</span><h2>{DOCS.find((doc) => doc.id === name)?.label}</h2><p>검증 근거와 실행 결과를 읽기 좋은 문서로 정리했습니다.</p></div>
        <button className="act go" type="button" onClick={() => window.print()} disabled={text === null || !!error}>인쇄 · PDF 저장</button>
      </div>
      <div className="bar-row report-controls">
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
          {lang === "ko" ? "영어 원문" : "한국어로 보기"}
        </button>
      </div>
      <Alarm error={error} />
      {text === null && !error ? <p className="quiet">보고서를 불러오는 중…</p> : <ReportView markdown={text ?? ""} />}
    </>
  );
}
