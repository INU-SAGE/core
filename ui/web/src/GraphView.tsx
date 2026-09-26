/**
 * Created: 2026-09-26 KST
 * Purpose: Display one evidence-linked investigation path from snapshot.json.
 * Input: target and run directory names. Output: an interactive read-only graph slice.
 * Dependencies: React and the existing dashboard API client; no graph library.
 */

import { useEffect, useState } from "react";
import { api } from "./api";
import { Alarm, Blank } from "./util";

type Node = { type?: string; value?: string; confidence?: number };
type Edge = { source: string; target: string; relation: string };
type Snapshot = { kg?: { nodes?: Record<string, Node>; edges?: Edge[] } };

export default function GraphView({ target, run }: { target: string; run: string }) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [selected, setSelected] = useState("");
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    let active = true;
    api.runDocument<Snapshot>(target, run, "snapshot")
      .then((data) => { if (active) { setSnapshot(data); setError(null); setSelected(""); } })
      .catch((reason) => { if (active) setError(reason); });
    return () => { active = false; };
  }, [target, run]);

  const nodes = snapshot?.kg?.nodes ?? {};
  const edges = snapshot?.kg?.edges ?? [];
  const hypotheses = Object.entries(nodes).filter(([, node]) => node.type === "hypothesis");
  const hypothesisId = hypotheses.some(([id]) => id === selected) ? selected : hypotheses[0]?.[0];
  const sources = edges.filter((edge) => edge.target === hypothesisId && edge.relation === "supports_hypothesis").map((edge) => edge.source);
  const probes = edges.filter((edge) => edge.source === hypothesisId && edge.relation === "tested_by").map((edge) => edge.target);
  const produced = edges.filter((edge) => probes.includes(edge.source) && edge.relation === "produced").map((edge) => edge.target);
  const observations = edges.filter((edge) => produced.includes(edge.source) && edge.relation === "supports").map((edge) => edge.target);

  const lane = (title: string, caption: string, ids: string[]) => (
    <section className="graph-lane">
      <div className="graph-lane-head"><span>{title}</span><b>{ids.length}</b></div>
      <p>{caption}</p>
      {ids.length ? ids.slice(0, 5).map((id) => (
        <div className="graph-node" key={id} title={id}>
          <strong>{nodes[id]?.value ?? id.replace(/^[^:]+:/, "")}</strong>
          <small>{nodes[id]?.type ?? id.split(":")[0]}</small>
        </div>
      )) : <div className="graph-empty">연결된 기록 없음</div>}
      {ids.length > 5 && <small className="graph-more">외 {ids.length - 5}개 · 전체 기록은 원본 snapshot.json에 보관</small>}
    </section>
  );

  if (error) return <Alarm error={error} />;
  if (!snapshot) return <p className="quiet">증거 흐름을 불러오는 중…</p>;
  if (!hypotheses.length) return <Blank title="이 실행에는 연결된 가설 경로가 없습니다.">후보와 증거 탭에서 개별 기록을 확인하세요.</Blank>;

  return (
    <div className="graph-view">
      <div className="graph-intro">
        <div><span className="eyebrow">EVIDENCE PATH</span><h2>증거가 이어진 과정</h2><p>수집된 증거가 어떤 가설과 프로브로 이어졌는지 한 경로씩 확인합니다. 선의 존재는 취약점 확정을 뜻하지 않습니다.</p></div>
        <div className="graph-counts"><span>노드 <strong>{Object.keys(nodes).length}</strong></span><span>연결 <strong>{edges.length}</strong></span></div>
      </div>
      <label className="graph-picker">가설 선택
        <select value={hypothesisId} onChange={(event) => setSelected(event.target.value)}>
          {hypotheses.map(([id, node]) => <option key={id} value={id}>{node.value || id}</option>)}
        </select>
      </label>
      <div className="graph-flow" aria-label="증거에서 관찰까지의 연결">
        {lane("01 · 근거", "가설을 뒷받침한 기존 증거", [...new Set(sources)])}
        <div className="graph-arrow" aria-hidden="true">→</div>
        {lane("02 · 가설", "검사할 가능성", hypothesisId ? [hypothesisId] : [])}
        <div className="graph-arrow" aria-hidden="true">→</div>
        {lane("03 · 프로브", "실제로 실행한 검사", [...new Set(probes)])}
        <div className="graph-arrow" aria-hidden="true">→</div>
        {lane("04 · 결과 증거", `${new Set(observations).size}개 관찰과 연결`, [...new Set(produced)])}
      </div>
    </div>
  );
}
