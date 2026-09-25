import { useState } from "react";

/** One evidence record, rendered as the record it is rather than as JSON.
 *
 *  The engine keys its confirmation rules off the typed observation list, so that
 *  list is the part a reviewer actually reads — it leads here, and the raw tool
 *  output sits behind a disclosure because it is mostly response noise. */
function ObservationValue({ value }: { value: string }) {
  const [open, setOpen] = useState(false);
  // A few observation types carry a whole serialised form; clamp those so one row
  // cannot push the rest of the record off the screen.
  if (value.length <= 160) return <>{value}</>;
  return (
    <>
      <span className={open ? undefined : "clamp"}>{value}</span>
      <button className="linky" onClick={() => setOpen(!open)}>
        {open ? "Show less" : `Show all ${value.length.toLocaleString()} characters`}
      </button>
    </>
  );
}

export default function EvidenceRecord({ record }: { record: Record<string, any> }) {
  const [showRaw, setShowRaw] = useState(false);

  const request = (record.request ?? {}) as Record<string, any>;
  const observations = Array.isArray(record.observations) ? record.observations : [];
  const reasons = Array.isArray(record.score_reasons) ? record.score_reasons : [];
  const stdout = String(record.stdout_excerpt ?? "");
  const stderr = String(record.stderr_excerpt ?? "");

  // request carries a fixed schema with many null slots; show only what was set.
  const requestLine = [request.method, request.path ?? request.url].filter(Boolean).join(" ");
  const requestDetail = Object.entries(request).filter(
    ([key, value]) =>
      !["method", "path", "url"].includes(key) &&
      value != null &&
      !(Array.isArray(value) && value.length === 0),
  );

  return (
    <div className="evidence">
      <div className="evidence-id">{record.evidence_id}</div>

      <div className="foot-facts" style={{ marginTop: 4 }}>
        <span>{record.tool}</span>
        {record.exit_code != null && <span>exit {record.exit_code}</span>}
        {record.deterministic_score != null && <span>score {record.deterministic_score}</span>}
      </div>

      {requestLine && (
        <>
          <h3>Request sent</h3>
          <div className="request-line">{requestLine}</div>
          {requestDetail.length > 0 && (
            <dl className="kv">
              {requestDetail.map(([key, value]) => (
                <div key={key}>
                  <dt>{key}</dt>
                  <dd>{typeof value === "object" ? JSON.stringify(value) : String(value)}</dd>
                </div>
              ))}
            </dl>
          )}
        </>
      )}

      {observations.length > 0 && (
        <>
          <h3>Observed</h3>
          <table className="sheet obs">
            <tbody>
              {observations.map((item: any, index: number) => (
                <tr key={index}>
                  <td className="obs-type">{item.type}</td>
                  <td className="obs-value"><ObservationValue value={String(item.value)} /></td>
                  <td className="obs-conf num">
                    {typeof item.confidence === "number" ? item.confidence.toFixed(2) : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {reasons.length > 0 && (
        <>
          <h3>Why this score</h3>
          <ul className="reasons">
            {reasons.map((reason: any, index: number) => (
              <li key={index}>{typeof reason === "string" ? reason : JSON.stringify(reason)}</li>
            ))}
          </ul>
        </>
      )}

      {(stdout || stderr) && (
        <details className="raw">
          <summary>Raw tool output</summary>
          {stdout && <pre className="record">{stdout}</pre>}
          {stderr && <pre className="record err">{stderr}</pre>}
        </details>
      )}

      <div className="raw-toggle">
        <button className="act small" onClick={() => setShowRaw(!showRaw)}>
          {showRaw ? "Hide raw JSON" : "Show raw JSON"}
        </button>
      </div>
      {showRaw && <pre className="record">{JSON.stringify(record, null, 2)}</pre>}
    </div>
  );
}
