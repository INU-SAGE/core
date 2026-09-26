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
        <Link to="/targets" className="backlink">← 대상 자산</Link>
        <h1>실행 기록 <small>{runs?.length ?? ""}</small></h1>
        <div className="subject">{runs?.[0]?.url ?? decoded}</div>
      </div>

      <Alarm error={error} />

      {runs && runs.length === 0 ? (
        <Blank title="이 대상의 실행 기록이 없습니다." />
      ) : (
        <div className="scroll-x list-panel">
          <table className="sheet">
            <thead>
              <tr>
                <th>실행</th>
                <th>검증</th>
                <th className="num">후보</th>
                <th>취약점 유형</th>
                <th className="num">HTTP</th>
                <th className="num">소요 시간</th>
                <th>수정</th>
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
                      {run.finding_verdict === "confirmed" && "확인됨"}
                      {run.finding_verdict === "likely" && "가능성 높음"}
                      {run.finding_verdict === "suspected" && "미확인"}
                      {!isTier(run.finding_verdict) && <span className="quiet">증거 없음</span>}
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
