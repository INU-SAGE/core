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

export default function ScanDetailPage() {
  const { scanId = "" } = useParams();
  const [scan, setScan] = useState<Scan | null>(null);
  const [lines, setLines] = useState<string[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [follow, setFollow] = useState(true);
  const streamRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.scan(scanId).then(setScan).catch(setError);
  }, [scanId]);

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

  return (
    <>
      <div className="masthead">
        <Link to="/scans" className="backlink">← 스캔 목록</Link>
        <h1>{scan ? (running ? "스캔 실행 중" : OUTCOME[scan.status] ?? "스캔") : "스캔"}</h1>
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
            {!running && scan.artifact_target && (
              <Link to={`/targets/${encodeURIComponent(scan.artifact_target)}`} className="act go">결과 보기</Link>
            )}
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

      <div className="bar-row">
        <label className="checkrow">
          <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
          새 로그 따라가기
        </label>
        <span className="quiet push">{lines.length.toLocaleString()}줄</span>
      </div>

      <div className="stream" ref={streamRef} role="log" aria-live="polite">
        {lines.length === 0 ? "엔진의 첫 로그를 기다리는 중…" : lines.join("\n")}
      </div>
    </>
  );
}
