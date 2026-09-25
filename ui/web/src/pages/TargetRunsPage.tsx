import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, type RunSummary } from "../api";
import { Alarm, Blank, Mark, fmtDuration, fmtNum, fmtWhen, isTier } from "../util";

export default function TargetRunsPage() {
  const { target = "" } = useParams();
  const decoded = decodeURIComponent(target);
  const [runs, setRuns] = useState<RunSummary[] | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    let active = true;
    api.runs(decoded)
      .then((result) => active && (setRuns(result.items), setError(null)))
      .catch((err) => active && setError(err));
    return () => { active = false; };
  }, [decoded]);

  return (
    <>
      <div className="masthead">
        <h1>Runs</h1>
        <div className="subject">{runs?.[0]?.url ?? decoded}</div>
        <div style={{ marginTop: 7 }}>
          <Link to="/targets" className="backlink">All targets</Link>
        </div>
      </div>

      <Alarm error={error} />

      {runs && runs.length === 0 ? (
        <Blank title="This target has no runs." />
      ) : (
        <div className="scroll-x">
          <table className="sheet">
            <thead>
              <tr>
                <th>Run</th>
                <th>Outcome</th>
                <th className="num">Candidates</th>
                <th>Classes</th>
                <th className="num">Requests</th>
                <th className="num">Duration</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              {runs?.map((run) => (
                <tr key={run.run}>
                  <td>
                    <Link to={`/targets/${encodeURIComponent(decoded)}/${run.run}`} className="machine">
                      {run.run}
                    </Link>
                  </td>
                  <td>
                    <span style={{ display: "inline-flex", alignItems: "center", gap: 7 }}>
                      {isTier(run.finding_verdict) && <Mark tier={run.finding_verdict} />}
                      {run.finding_verdict === "confirmed" && "Proven"}
                      {run.finding_verdict === "likely" && "Likely"}
                      {run.finding_verdict === "suspected" && "Unproven"}
                      {!isTier(run.finding_verdict) && <span className="quiet">No confirmation</span>}
                    </span>
                  </td>
                  <td className="num">{run.candidate_count}</td>
                  <td className="quiet">{run.top_vuln_classes.join(", ") || "—"}</td>
                  <td className="num">{fmtNum(run.http_requests)}</td>
                  <td className="num">{fmtDuration(run.total_run_ms)}</td>
                  <td className="quiet">{fmtWhen(run.modified_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
