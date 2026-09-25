import { useEffect, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type Scan } from "../api";
import { Alarm, State, fmtTime } from "../util";

const ACTIVE = new Set(["starting", "running", "stopping"]);

const OUTCOME: Record<string, string> = {
  completed: "Scan finished",
  stopped: "Scan stopped",
  failed: "Scan failed",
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
        <h1>{scan ? (running ? "Scan running" : OUTCOME[scan.status] ?? "Scan") : "Scan"}</h1>
        {scan && <div className="subject">{scan.target}</div>}
        <div style={{ marginTop: 7 }}>
          <Link to="/scans" className="backlink">All scans</Link>
        </div>
      </div>

      <Alarm error={error} />

      {scan && (
        <>
          <div className="bar-row">
            <State value={scan.status} />
            <span className="quiet">{scan.profile}</span>
            <span className="quiet">{scan.scan_mode}</span>
            {scan.offline && <span className="quiet">no remote LLM</span>}
            <span className="push" />
            {running && (
              <button className="act stop" onClick={() => api.stopScan(scanId).then(setScan).catch(setError)}>
                Stop
              </button>
            )}
            {!running && scan.artifact_target && (
              <Link to={`/targets/${encodeURIComponent(scan.artifact_target)}`}>
                <button className="act go">See results</button>
              </Link>
            )}
          </div>

          <div className="foot-facts">
            <span>scope {scan.scope.join(", ")}</span>
            <span>started {fmtTime(scan.started_at)}</span>
            {scan.finished_at && <span>finished {fmtTime(scan.finished_at)}</span>}
            {scan.exit_code !== null && <span>exit {scan.exit_code}</span>}
          </div>

          {scan.error && <div className="alarm" style={{ marginTop: 14 }}>{scan.error}</div>}

          <details style={{ margin: "16px 0" }}>
            <summary className="quiet" style={{ cursor: "pointer" }}>Show the command that ran</summary>
            <pre className="record" style={{ marginTop: 8 }}>{scan.command}</pre>
          </details>
        </>
      )}

      <div className="bar-row">
        <label className="checkrow">
          <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
          Follow new lines
        </label>
        <span className="quiet push">{lines.length.toLocaleString()} lines</span>
      </div>

      <div className="stream" ref={streamRef} role="log" aria-live="polite">
        {lines.length === 0 ? "Waiting for the engine's first line." : lines.join("\n")}
      </div>
    </>
  );
}
