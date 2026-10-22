import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type Scan } from "../api";
import { Alarm, State, fmtTime } from "../util";

const ACTIVE = new Set(["starting", "running", "stopping"]);

const OUTCOME: Record<string, string> = {
  completed: "스캔 완료",
  stopped: "스캔 중지됨",
  failed: "스캔 실패",
};

const TOOL_LABEL: Record<string, string> = {
  http_request: "HTTP 응답 확인", browser_visit: "브라우저 탐색",
  differential_probe: "응답 차이 검증", authz_probe: "접근 권한 검증",
  object_id_probe: "객체 접근 검증", identity_header_probe: "인증 경계 검증",
  ssti_probe: "템플릿 입력 검증", nosqli_probe: "NoSQL 입력 검증",
  misconfig_probe: "설정 점검", command_injection_probe: "명령 입력 검증",
};

function activityFromLog(lines: string[]) {
  return lines.flatMap((line) => {
    const time = line.match(/^\d{4}-\d{2}-\d{2} (\d{2}:\d{2}:\d{2})/)?.[1] ?? "";
    if (line.includes(" session_start")) return [{ time, title: "점검 시작", detail: "대상과 실행 정책을 준비했습니다." }];
    if (line.includes(" report_ready")) return [{ time, title: "보고서 생성", detail: "검증 결과를 문서로 정리했습니다." }];
    const step = line.match(/ step_done tool=([\w-]+) exit_code=(-?\d+)(?: observations=(\d+))?/);
    if (!step) return [];
    return [{
      time,
      title: TOOL_LABEL[step[1]] ?? step[1].replaceAll("_", " "),
      detail: step[2] === "0" ? `${step[3] ?? "0"}개 관찰 기록` : `도구 종료 코드 ${step[2]}`,
    }];
  });
}

export default function ScanDetailPage() {
  const { scanId = "" } = useParams();
  const [scan, setScan] = useState<Scan | null>(null);
  const [lines, setLines] = useState<string[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [follow, setFollow] = useState(true);
  const [resultRun, setResultRun] = useState("");
  const streamRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setLines([]);
    setResultRun("");
    api.scan(scanId).then(setScan).catch(setError);
  }, [scanId]);

  useEffect(() => {
    if (scan?.status !== "completed" || !scan.artifact_target) return;
    let active = true;
    api.runs(scan.artifact_target).then(({ items }) => {
      const latest = items.find((item) => item.modified_at >= scan.started_at);
      if (active) setResultRun(latest?.run ?? "");
    }).catch(() => undefined);
    return () => { active = false; };
  }, [scan?.status, scan?.artifact_target, scan?.started_at]);

  // Server-sent events carry the child process output. The server closes the stream
  // once the scan reaches a terminal state, so there is no polling fallback.
  useEffect(() => {
    const source = new EventSource(`/api/scans/${scanId}/stream`);
    source.addEventListener("log", (event) => {
      setLines((current) => [...current, (event as MessageEvent).data]);
    });
    source.addEventListener("status", (event) => {
      const status = (event as MessageEvent).data as Scan["status"];
      setScan((current) => (current ? { ...current, status } : current));
    });
    source.addEventListener("done", () => {
      source.close();
      api.scan(scanId).then(setScan).catch(() => undefined);
    });
    source.onerror = () => source.close();
    return () => source.close();
  }, [scanId]);

  useEffect(() => {
    if (follow && streamRef.current) streamRef.current.scrollTop = streamRef.current.scrollHeight;
  }, [lines, follow]);

  const running = scan ? ACTIVE.has(scan.status) : false;
  const activity = activityFromLog(lines);
  const steps = activity.filter((item) => item.detail.includes("관찰 기록") || item.detail.includes("종료 코드"));
  const observed = steps.reduce((sum, item) => sum + (Number(item.detail.match(/^(\d+)개 관찰/)?.[1]) || 0), 0);
  const latestStep = steps[steps.length - 1];

  return (
    <>
      <div className="masthead">
        <Link to="/scans" className="backlink">← 스캔 목록</Link>
        <span className="eyebrow">02 / LIVE EXECUTION</span>
        <h1>{running && <span className="live-pulse" aria-hidden="true" />}{scan ? (running ? "스캔 실행 중" : OUTCOME[scan.status] ?? "스캔") : "스캔"}</h1>
        {scan && <div className="subject">{scan.target}</div>}
      </div>

      <Alarm error={error} />

      {scan && (
        <>
          <div className="bar-row">
            <State value={scan.status} />
            <span className="quiet">{scan.profile}</span>
            <span className="quiet">{scan.scan_mode}</span>
            {scan.offline && <span className="quiet">원격 LLM 미사용</span>}
            {scan.passive_only && <span className="quiet">탐색 단계</span>}
            {scan.auto_auth && <span className="quiet">자동 로그인</span>}
            {scan.auto_idor && <span className="quiet">자동 IDOR</span>}
            {scan.wargame && <span className="quiet">flag 확인</span>}
            {scan.poc && <span className="quiet">PoC</span>}
            {scan.burp && <span className="quiet">Burp MCP</span>}
            {scan.interactive_login && <span className="quiet">브라우저 로그인</span>}
            <span className="push" />
            {running && (
              <button className="act stop" onClick={() => api.stopScan(scanId).then(setScan).catch(setError)}>
                중지
              </button>
            )}
            {resultRun && (
              <Link to={`/targets/${encodeURIComponent(scan.artifact_target)}/${encodeURIComponent(resultRun)}`} className="act go">결과 보고서 →</Link>
            )}
            {!running && scan.artifact_target && (
              <Link to={`/targets/${encodeURIComponent(scan.artifact_target)}`} className="act">실행 기록</Link>
            )}
          </div>

          <div className="scan-overview" aria-label="점검 진행 개요">
            <div className="scan-overview-copy" aria-live="polite">
              <span className="eyebrow">{running ? "LIVE / SCAN WORKFLOW" : "SCAN WORKFLOW"}</span>
              <h2>{running ? <>점검 진행 중<span className="loading-dots" aria-hidden="true">...</span></> : scan.status === "completed" ? "점검 결과가 준비되었습니다" : scan.status === "failed" ? "점검이 실패했습니다" : "점검이 중지되었습니다"}</h2>
              <p>{running ? (latestStep ? `최근 완료: ${latestStep.title} · 다음 작업 확인 중` : "대상에 연결하고 첫 작업을 준비하고 있습니다.") : "실제 실행 로그에서 확인된 단계만 표시했습니다."}</p>
            </div>
            <div className="scan-steps">
              <div className={activity.some((item) => item.title === "점검 시작") ? "seen" : ""}><b>01</b><span>대상 준비</span><small>범위와 정책 확인</small></div>
              <div className={steps.length ? "seen" : ""}><b>02</b><span>탐색 · 검증</span><small>{steps.length ? `${steps.length}개 실행 단계` : "실행 기록 대기"}</small></div>
              <div className={activity.some((item) => item.title === "보고서 생성") ? "seen" : ""}><b>03</b><span>결과 정리</span><small>{scan.status === "completed" ? "실행 완료" : "보고서 대기"}</small></div>
            </div>
          </div>

          <div className="scan-stat-grid">
            <div><span>실행 단계</span><strong>{steps.length.toLocaleString()}</strong></div>
            <div><span>기록된 관찰</span><strong>{observed.toLocaleString()}</strong></div>
            <div><span>수집된 로그</span><strong>{lines.length.toLocaleString()}</strong></div>
          </div>

          <div className="live-console" aria-label="최근 실행 로그 요약">
            <div><span className={running ? "live-console-dot active" : "live-console-dot"} />{running ? "실시간 로그" : "마지막 실행 로그"}<small>최근 {Math.min(activity.length, 3)}개</small></div>
            {activity.length ? activity.slice(-3).reverse().map((item, index) => <p key={`${item.time}-${index}`}><time>{item.time || "--:--:--"}</time><span>{item.title}</span><small>{item.detail}</small></p>) : <p className="live-console-empty">실행 기록을 기다리는 중...</p>}
          </div>

          <div className="foot-facts">
            <span>허용 범위 {scan.scope.join(", ")}</span>
            <span>시작 {fmtTime(scan.started_at)}</span>
            {scan.finished_at && <span>종료 {fmtTime(scan.finished_at)}</span>}
            {scan.exit_code !== null && <span>종료 코드 {scan.exit_code}</span>}
          </div>

          {scan.error && <div className="alarm" style={{ marginTop: 14 }}>{scan.error}</div>}
          {running && scan.interactive_login && <div className="aside" style={{ marginTop: 14 }}>열린 브라우저에서 로그인을 마치고 지정한 완료 URL로 이동하세요. 그 후 스캔이 자동으로 이어집니다.</div>}

          <details style={{ margin: "16px 0" }}>
            <summary className="quiet" style={{ cursor: "pointer" }}>실행 명령 보기</summary>
            <pre className="record" style={{ marginTop: 8 }}>{scan.command}</pre>
          </details>
        </>
      )}

      <div className="section-heading"><h2>이행 과정</h2><span className="quiet">실행 로그 기반 · 최근 기록</span></div>
      {activity.length ? <ol className="activity-list">
        {activity.slice(-8).reverse().map((item, index) => <li key={`${item.time}-${index}`}><time>{item.time || "실행 중"}</time><div><strong>{item.title}</strong><span>{item.detail}</span></div></li>)}
      </ol> : <div className="blank"><strong>첫 작업을 기다리는 중입니다.</strong>실행이 시작되면 확인된 단계가 여기에 표시됩니다.</div>}

      <details className="log-drawer">
        <summary>원본 실행 로그 <span>{lines.length.toLocaleString()}줄 · 상세 진단용</span></summary>
        <div className="bar-row">
          <label className="checkrow">
            <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
            새 로그 따라가기
          </label>
        </div>
        <div className="stream" ref={streamRef} role="log" aria-live="off">
          {lines.length === 0 ? "엔진의 첫 로그를 기다리는 중…" : lines.join("\n")}
        </div>
      </details>
    </>
  );
}
