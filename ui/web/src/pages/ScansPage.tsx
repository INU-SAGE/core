import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, type Scan } from "../api";
import { Alarm, Blank, State, fmtTime } from "../util";

const ACTIVE = new Set(["starting", "running", "stopping"]);

export default function ScansPage() {
  const navigate = useNavigate();
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [starting, setStarting] = useState(false);

  const [target, setTarget] = useState("");
  const [scope, setScope] = useState("");
  const [profile, setProfile] = useState("safe");
  const [scanMode, setScanMode] = useState("balanced");
  const [instruction, setInstruction] = useState("");
  const [offline, setOffline] = useState(false);
  const [maxRequests, setMaxRequests] = useState("");
  const [maxRps, setMaxRps] = useState("");

  const refresh = () => api.scans().then((result) => setScans(result.items)).catch(setError);

  useEffect(() => {
    refresh();
    const timer = setInterval(refresh, 3000);
    return () => clearInterval(timer);
  }, []);

  // Offer the target's host as the scope rule until the operator types their own.
  const suggestScope = (value: string) => {
    if (scope.trim()) return;
    try {
      const url = new URL(value.includes("://") ? value : `http://${value}`);
      if (url.hostname) setScope(url.hostname);
    } catch {
      /* an incomplete URL simply yields no suggestion */
    }
  };

  const start = async (event: React.FormEvent) => {
    event.preventDefault();
    setStarting(true);
    setError(null);
    try {
      const scan = await api.startScan({
        target: target.trim(),
        scope: scope.split(",").map((item) => item.trim()).filter(Boolean),
        profile, scan_mode: scanMode, instruction: instruction.trim(), offline,
        max_requests: maxRequests || null,
        max_rps: maxRps || null,
      });
      navigate(`/scans/${scan.scan_id}`);
    } catch (err) {
      setError(err);
    } finally {
      setStarting(false);
    }
  };

  const running = scans.filter((scan) => ACTIVE.has(scan.status)).length;

  return (
    <>
      <div className="masthead">
        <h1>Scans</h1>
        <p className="quiet" style={{ margin: "5px 0 0" }}>
          {running > 0 ? `${running} running` : "Nothing running"}
        </p>
      </div>

      <Alarm error={error} />

      <form className="form" onSubmit={start}>
        <div className="fields">
          <div className="field half">
            <label htmlFor="scan-target">Target URL</label>
            <input id="scan-target" required placeholder="http://127.0.0.1:3000/"
              value={target} onChange={(e) => setTarget(e.target.value)}
              onBlur={(e) => suggestScope(e.target.value)} />
          </div>
          <div className="field half">
            <label htmlFor="scan-scope">Scope</label>
            <input id="scan-scope" required placeholder="127.0.0.1, *.example.com, 10.0.0.0/8"
              value={scope} onChange={(e) => setScope(e.target.value)} />
            <span className="help">
              Only these hosts are touched. An empty scope means no restriction to the engine, so it is required.
            </span>
          </div>
          <div className="field">
            <label htmlFor="scan-profile">Profile</label>
            <select id="scan-profile" value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="safe">safe</option>
              <option value="normal">normal</option>
              <option value="exploit">exploit</option>
            </select>
            <span className="help">
              {profile === "safe" && "Non-destructive checks only."}
              {profile === "normal" && "Same range as safe: the engine gate currently treats both the same."}
              {profile === "exploit" && "Runs destructive steps too."}
            </span>
          </div>
          <div className="field">
            <label htmlFor="scan-mode">Depth</label>
            <select id="scan-mode" value={scanMode} onChange={(e) => setScanMode(e.target.value)}>
              <option value="quick">quick</option>
              <option value="balanced">balanced</option>
              <option value="deep">deep</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="scan-req">Max requests</label>
            <input id="scan-req" type="number" min={1} placeholder="engine default"
              value={maxRequests} onChange={(e) => setMaxRequests(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="scan-rps">Max requests per second</label>
            <input id="scan-rps" type="number" step="0.1" min={0.01} placeholder="engine default"
              value={maxRps} onChange={(e) => setMaxRps(e.target.value)} />
          </div>
          <div className="field wide">
            <label htmlFor="scan-instruction">Instruction for the engine</label>
            <input id="scan-instruction" placeholder="e.g. focus on authorisation boundaries after login"
              value={instruction} onChange={(e) => setInstruction(e.target.value)} />
          </div>
        </div>

        <div className="bar-row" style={{ marginTop: 18, marginBottom: 0 }}>
          <label className="checkrow">
            <input type="checkbox" checked={offline} onChange={(e) => setOffline(e.target.checked)} />
            Run without a remote LLM
          </label>
          <button className="act go push" type="submit" disabled={starting}>
            {starting ? "Starting" : "Start scan"}
          </button>
        </div>

        {profile === "exploit" && (
          <div className="alarm" style={{ marginTop: 16, marginBottom: 0 }}>
            The exploit profile runs destructive steps. Use it only on targets you have written authorisation for.
          </div>
        )}
      </form>

      <h2>Scans you started</h2>
      {scans.length === 0 ? (
        <Blank title="No scans started in this session.">
          Enter a target and scope above; the run appears here and you can follow its log live.
        </Blank>
      ) : (
        <div className="scroll-x">
          <table className="sheet">
            <thead>
              <tr>
                <th>State</th>
                <th>Target</th>
                <th>Profile</th>
                <th>Scope</th>
                <th>Started</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {scans.map((scan) => (
                <tr key={scan.scan_id}>
                  <td><State value={scan.status} /></td>
                  <td>
                    <Link to={`/scans/${scan.scan_id}`} className="machine clip"
                      style={{ display: "block" }}>{scan.target}</Link>
                  </td>
                  <td>{scan.profile}</td>
                  <td className="machine clip" style={{ color: "var(--muted)" }}>{scan.scope.join(", ")}</td>
                  <td className="quiet">{fmtTime(scan.started_at)}</td>
                  <td>
                    {ACTIVE.has(scan.status) && (
                      <button className="act small stop"
                        onClick={() => api.stopScan(scan.scan_id).then(refresh).catch(setError)}>
                        Stop
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
