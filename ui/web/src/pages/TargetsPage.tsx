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
        <h1>Targets</h1>
        <p className="quiet" style={{ margin: "5px 0 0" }}>
          {loading ? "Loading" : `${total.toLocaleString()} scanned`}
        </p>
      </div>

      <div className="bar-row">
        <input
          className="grow"
          type="search"
          placeholder="Filter by path or host"
          aria-label="Filter targets"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
      </div>

      <Alarm error={error} />

      {data && data.items.length === 0 ? (
        debounced ? (
          <Blank title={`No target matches "${debounced}".`}>Shorten the filter, or clear it.</Blank>
        ) : (
          <Blank title="No scans yet.">
            <Link to="/scans">Start a scan</Link> and its results land here.
          </Blank>
        )
      ) : (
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
                  <span className="target-proof">{proof || <span className="quiet">—</span>}</span>
                  <span className="target-runs">{item.run_count > 1 ? `${item.run_count} runs` : ""}</span>
                  <span className="target-when">{fmtWhen(item.modified_at)}</span>
                </Link>
              </li>
            );
          })}
        </ol>
      )}

      {total > PAGE_SIZE && (
        <div className="bar-row" style={{ marginTop: 18 }}>
          <span className="quiet">
            {offset + 1}–{Math.min(offset + PAGE_SIZE, total)} / {total.toLocaleString()}
          </span>
          <span className="push" />
          <button className="act" disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>Previous</button>
          <button className="act" disabled={offset + PAGE_SIZE >= total}
            onClick={() => setOffset(offset + PAGE_SIZE)}>Next</button>
        </div>
      )}
    </>
  );
}
