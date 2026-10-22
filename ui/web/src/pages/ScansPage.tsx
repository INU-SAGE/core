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
  const [maxWallTime, setMaxWallTime] = useState("");
  const [maxCandidates, setMaxCandidates] = useState("");
  const [llmBudget, setLlmBudget] = useState("");
  const [programRules, setProgramRules] = useState("");
  const [passiveOnly, setPassiveOnly] = useState(false);
  const [triageWithLlm, setTriageWithLlm] = useState(false);
  const [autoAuth, setAutoAuth] = useState(false);
  const [autoIdor, setAutoIdor] = useState(false);
  const [wargame, setWargame] = useState(false);
  const [poc, setPoc] = useState(false);
  const [burp, setBurp] = useState(false);
  const [interactiveLogin, setInteractiveLogin] = useState(false);
  const [loginUrl, setLoginUrl] = useState("");
  const [loginCompleteUrl, setLoginCompleteUrl] = useState("");
  const [loginBrowser, setLoginBrowser] = useState("chromium");
  const [loginTimeout, setLoginTimeout] = useState("300");
  const [authScope, setAuthScope] = useState("");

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
        max_wall_time: maxWallTime || null,
        max_candidates: maxCandidates || null,
        llm_budget_usd: llmBudget || null,
        program_rules: programRules.trim(),
        passive_only: passiveOnly, triage_with_llm: triageWithLlm,
        auto_auth: autoAuth, auto_idor: autoIdor,
        wargame, poc, burp,
        interactive_login: interactiveLogin, login_url: loginUrl.trim(),
        login_complete_url: loginCompleteUrl.trim(), login_browser: loginBrowser,
        login_timeout: loginTimeout, auth_scope: authScope.split(",").map((item) => item.trim()).filter(Boolean),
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
        <span className="eyebrow">01 / ASSESSMENT</span>
        <h1>취약점 점검</h1>
        <p className="lead">대상과 허용 범위를 지정하고, 점검 과정부터 결과 보고서까지 한 곳에서 확인합니다.</p>
      </div>

      <Alarm error={error} />

      <form className="form" onSubmit={start}>
        <div className="form-heading"><h2>대상과 범위</h2></div>
        <div className="fields">
          <div className="field half">
            <label htmlFor="scan-target">대상 URL</label>
            <input id="scan-target" required placeholder="http://127.0.0.1:3000/"
              value={target} onChange={(e) => setTarget(e.target.value)}
              onBlur={(e) => suggestScope(e.target.value)} />
          </div>
          <div className="field half">
            <label htmlFor="scan-scope">허용 범위 · Scope</label>
            <input id="scan-scope" required placeholder="127.0.0.1, *.example.com, 10.0.0.0/8"
              value={scope} onChange={(e) => setScope(e.target.value)} />
            <span className="help">허용된 호스트만 입력 · 쉼표로 구분</span>
          </div>
        </div>

        <div className="form-heading"><h2>실행 방식</h2></div>
        <div className="fields">
          <div className="field">
            <label htmlFor="scan-profile">프로필</label>
            <select id="scan-profile" value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="safe">안전 · safe</option>
              <option value="normal">일반 · normal</option>
              <option value="exploit">익스플로잇 · exploit</option>
            </select>
            <span className="help">
              {profile === "safe" && "파괴적 검증은 제외합니다."}
              {profile === "normal" && "현재 엔진에서는 안전 프로필과 같은 제한을 적용합니다."}
              {profile === "exploit" && "파괴적 단계도 허용합니다."}
            </span>
          </div>
          <div className="field">
            <label htmlFor="scan-mode">검사 깊이</label>
            <select id="scan-mode" value={scanMode} onChange={(e) => setScanMode(e.target.value)}>
              <option value="quick">빠르게 · quick</option>
              <option value="balanced">균형 · balanced</option>
              <option value="deep">깊게 · deep</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="scan-req">최대 HTTP 요청</label>
            <input id="scan-req" type="number" min={1} max={1000000} placeholder="엔진 기본값"
              value={maxRequests} onChange={(e) => setMaxRequests(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="scan-rps">초당 요청 한도</label>
            <input id="scan-rps" type="number" step="0.01" min={0.01} max={1000} placeholder="엔진 기본값"
              value={maxRps} onChange={(e) => setMaxRps(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="scan-time">최대 실행 시간 · 초</label>
            <input id="scan-time" type="number" min={1} max={86400} placeholder="엔진 기본값"
              value={maxWallTime} onChange={(e) => setMaxWallTime(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="scan-candidates">최대 후보 수</label>
            <input id="scan-candidates" type="number" min={1} max={1000} placeholder="엔진 기본값"
              value={maxCandidates} onChange={(e) => setMaxCandidates(e.target.value)} />
          </div>
          <div className="field wide">
            <label htmlFor="scan-instruction">엔진에 전달할 지시사항</label>
            <textarea id="scan-instruction" rows={3} maxLength={2000}
              placeholder="예: 로그인 후 계정 간 접근 권한을 중점적으로 확인"
              value={instruction} onChange={(e) => setInstruction(e.target.value)} />
          </div>
        </div>

        <details className="advanced">
          <summary>고급 설정</summary>
          <div className="advanced-body">
            <div className="field wide">
              <label htmlFor="scan-rules">프로그램 정책 · 자연어</label>
              <textarea id="scan-rules" rows={5} maxLength={10000}
                placeholder="허용 대상, 금지 행위, 요청 속도, 계정 사용 조건 등을 그대로 붙여 넣으세요."
                value={programRules} onChange={(e) => setProgramRules(e.target.value)} />
              <span className="help">허용·금지 조건을 그대로 붙여넣기</span>
            </div>
            <div className="advanced-options">
              <label className="option"><input type="checkbox" checked={passiveOnly} onChange={(e) => {
                setPassiveOnly(e.target.checked);
                if (e.target.checked) { setWargame(false); setPoc(false); setBurp(false); }
                else setTriageWithLlm(false);
              }} /><span><strong>탐색 단계만</strong></span></label>
              <label className="option"><input type="checkbox" checked={triageWithLlm} disabled={!passiveOnly || offline}
                onChange={(e) => setTriageWithLlm(e.target.checked)} /><span><strong>후보 LLM 검토</strong></span></label>
              <label className="option"><input type="checkbox" checked={autoAuth} onChange={(e) => setAutoAuth(e.target.checked)} /><span><strong>자동 계정 생성·로그인</strong></span></label>
              <label className="option"><input type="checkbox" checked={autoIdor} onChange={(e) => setAutoIdor(e.target.checked)} /><span><strong>자동 IDOR 검증</strong></span></label>
              <label className="option"><input type="checkbox" checked={interactiveLogin} onChange={(e) => setInteractiveLogin(e.target.checked)} /><span><strong>브라우저 로그인</strong></span></label>
              <label className="option"><input type="checkbox" checked={wargame} disabled={passiveOnly} onChange={(e) => setWargame(e.target.checked)} /><span><strong>랩 flag 확인</strong></span></label>
              <label className="option"><input type="checkbox" checked={poc} disabled={passiveOnly} onChange={(e) => setPoc(e.target.checked)} /><span><strong>PoC 실행</strong></span></label>
              <label className="option"><input type="checkbox" checked={burp} disabled={passiveOnly} onChange={(e) => setBurp(e.target.checked)} /><span><strong>Burp MCP 사용</strong></span></label>
            </div>
            {interactiveLogin && <div className="login-fields">
              <div className="field half"><label htmlFor="scan-login-url">로그인 페이지 URL</label><input id="scan-login-url" type="url" placeholder="비우면 대상 URL 사용" value={loginUrl} onChange={(e) => setLoginUrl(e.target.value)} /></div>
              <div className="field half"><label htmlFor="scan-login-complete">로그인 완료 URL 패턴 · 필수</label><input id="scan-login-complete" required placeholder="**/dashboard*" value={loginCompleteUrl} onChange={(e) => setLoginCompleteUrl(e.target.value)} /></div>
              <div className="field"><label htmlFor="scan-login-browser">로그인 브라우저</label><select id="scan-login-browser" value={loginBrowser} onChange={(e) => setLoginBrowser(e.target.value)}><option value="chromium">Chromium</option><option value="chrome">Chrome</option><option value="msedge">Edge</option></select></div>
              <div className="field"><label htmlFor="scan-login-timeout">로그인 제한 시간 · 초</label><input id="scan-login-timeout" type="number" min={1} max={3600} required value={loginTimeout} onChange={(e) => setLoginTimeout(e.target.value)} /></div>
              <div className="field half"><label htmlFor="scan-auth-scope">로그인용 추가 호스트</label><input id="scan-auth-scope" placeholder="idp.example.com, login.example.com" value={authScope} onChange={(e) => setAuthScope(e.target.value)} /></div>
            </div>}
            <div className="field budget-field">
              <label htmlFor="scan-budget">LLM 예산 기록 · USD</label>
              <input id="scan-budget" type="number" step="0.01" min={0.01} max={10000} placeholder="입력 안 함"
                value={llmBudget} onChange={(e) => setLlmBudget(e.target.value)} />
              <span className="help">표시용 예산 · 결제 상한 아님</span>
            </div>
          </div>
        </details>

        <div className="form-actions">
          <label className="checkrow">
            <input type="checkbox" checked={offline} onChange={(e) => { setOffline(e.target.checked); if (e.target.checked) setTriageWithLlm(false); }} />
            원격 LLM 없이 실행
          </label>
          <button className="act go push" type="submit" disabled={starting}>
            {starting ? "시작하는 중…" : "스캔 시작"}
          </button>
        </div>

        {profile === "exploit" && (
          <div className="alarm" style={{ marginTop: 16, marginBottom: 0 }}>
            익스플로잇 프로필에는 파괴적 단계가 포함됩니다. 서면 허가된 대상에서만 사용하세요.
          </div>
        )}
      </form>

      <div className="section-heading"><h2>실행 기록</h2><span className="quiet">{running > 0 ? `${running}개 실행 중` : ""}</span></div>
      {scans.length === 0 ? (
        <Blank title="실행 기록이 없습니다." />
      ) : (
        <div className="scroll-x list-panel">
          <table className="sheet">
            <thead>
              <tr>
                <th>상태</th>
                <th>대상</th>
                <th>프로필</th>
                <th>범위</th>
                <th>시작</th>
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
                        중지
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
