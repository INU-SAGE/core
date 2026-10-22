import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api, type TargetItem } from "../api";
import { Alarm, Blank, Mark, fmtWhen, isTier, proofLabel, splitUrl } from "../util";

const PAGE_SIZE = 40;

export default function TargetsPage() {
  const [query, setQuery] = useState("");
  const [debounced, setDebounced] = useState("");
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<{ total: number; items: TargetItem[] } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);

  // Filtering runs over hundreds of directories; debounce so each keystroke is not a request.
  useEffect(() => {
    const timer = setTimeout(() => { setDebounced(query); setOffset(0); }, 250);
    return () => clearTimeout(timer);
  }, [query]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api.targets(debounced, PAGE_SIZE, offset)
      .then((result) => active && (setData(result), setError(null)))
      .catch((err) => active && setError(err))
      .finally(() => active && setLoading(false));
    return () => { active = false; };
  }, [debounced, offset]);

  const total = data?.total ?? 0;

  return (
    <>
      <div className="masthead">
        <div className="page-title"><h1>대상 자산 <small>{loading ? "" : total.toLocaleString()}</small></h1><Link to="/scans" className="act go">새 점검 시작 →</Link></div>
      </div>

      <div className="bar-row target-toolbar">
        <label className="search-field grow">
          <span aria-hidden="true">⌕</span>
        <input
          type="search"
          placeholder="주소, 경로 또는 호스트 검색"
          aria-label="대상 검색"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
        </label>
        {query && <button className="act" onClick={() => setQuery("")}>검색 지우기</button>}
      </div>

      <Alarm error={error} />

      {data && data.items.length === 0 ? (
        debounced ? (
          <Blank title={`"${debounced}" 검색 결과가 없습니다.`} />
        ) : (
          <Blank title="아직 실행 결과가 없습니다."><Link to="/scans">New Scan</Link></Blank>
        )
      ) : (
        <div className="list-panel">
          <div className="target-list-head" aria-hidden="true"><span>대상 경로</span><span>검증 결과</span><span>실행</span><span>수정</span></div>
          <ol className="target-list">
          {data?.items.map((item) => {
            const { endpoint, host } = splitUrl(item.url, item.target);
            const proof = proofLabel(item.proof);
            return (
              <li key={item.target}>
                <Link to={`/targets/${encodeURIComponent(item.target)}`}>
                  <span className="target-mark">
                    {isTier(item.finding_verdict) ? <Mark tier={item.finding_verdict} /> : null}
                  </span>
                  <span className="target-name">
                    <span className="target-endpoint">{endpoint}</span>
                    {host && <span className="target-host">{host}</span>}
                  </span>
                  <span className={`target-proof${item.finding_verdict === "confirmed" ? " proven" : ""}`}>{proof || <span className="quiet">증거 없음</span>}</span>
                  <span className="target-runs">{item.run_count ? `${item.run_count}회` : "—"}</span>
                  <span className="target-when">{fmtWhen(item.modified_at)}</span>
                </Link>
              </li>
            );
          })}
          </ol>
        </div>
      )}

      {total > PAGE_SIZE && (
        <div className="bar-row" style={{ marginTop: 18 }}>
          <span className="quiet">{offset + 1}–{Math.min(offset + PAGE_SIZE, total)} / {total.toLocaleString()}</span>
          <span className="push" />
          <button className="act" disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>이전</button>
          <button className="act" disabled={offset + PAGE_SIZE >= total}
            onClick={() => setOffset(offset + PAGE_SIZE)}>다음</button>
        </div>
      )}
    </>
  );
}
