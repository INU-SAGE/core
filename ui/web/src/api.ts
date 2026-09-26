/** Typed client for the dashboard API. Target and run names travel as query
 *  parameters because artifact directory names legitimately contain "?" and "=". */

export type TargetItem = {
  target: string;
  /** The target URL as the engine recorded it; null when no run stored one. */
  url: string | null;
  run_count: number;
  modified_at: number;
  latest_run: string | null;
  finding_verdict: string;
  proof: Record<string, number>;
};

export type RunSummary = {
  target: string;
  run: string;
  url: string | null;
  modified_at: number;
  verdict: string;
  final_score: number | null;
  finding_verdict: string;
  candidate_count: number;
  top_vuln_classes: string[];
  http_requests: number | null;
  total_run_ms: number | null;
};

export type Candidate = {
  candidate_id: string;
  vuln_class: string;
  target: string;
  surface: string;
  parameter: string | null;
  summary: string;
  score: number;
  evidence_ids: string[];
  missing: string[];
  state: string;
  source: string;
  support_count?: number;
  source_tools?: string[];
  signal_types?: string[];
};

/** A deterministic confirmation record: the engine's own per-claim proof status.
 *  `authority: "deterministic_confirmation"` and `llm_overridable: false` mean an
 *  LLM review may judge the run as a whole but cannot change this verdict. */
export type Confirmation = {
  vuln_class: string;
  status: "confirmed" | "likely" | "suspected";
  severity: string;
  confidence: number;
  rationale: string;
  signals: string[];
  evidence_ids: string[];
  source: string;
  surface: string;
  method: string;
  parameter: string;
  impact_basis: string;
  authority: string;
  llm_overridable: boolean;
};

export type Finding = {
  finding_id: string;
  candidate: Candidate | Record<string, never>;
  evidence_files: string[];
};

export type RunDetail = {
  summary: RunSummary;
  documents: {
    candidates: { candidates?: Candidate[]; budget?: Record<string, unknown>; count?: number } | null;
    verification: Record<string, any> | null;
    metrics: Record<string, any> | null;
    llm_usage: Record<string, any> | null;
  };
  findings: Finding[];
};

export type Scan = {
  scan_id: string;
  status: "starting" | "running" | "stopping" | "completed" | "failed" | "stopped";
  target: string;
  profile: string;
  scan_mode: string;
  scope: string[];
  offline: boolean;
  passive_only: boolean;
  auto_auth: boolean;
  auto_idor: boolean;
  wargame: boolean;
  poc: boolean;
  burp: boolean;
  interactive_login: boolean;
  started_at: number;
  finished_at: number | null;
  exit_code: number | null;
  error: string;
  artifact_target: string;
  log_lines: number;
  command: string;
};

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
  });
  if (!response.ok) {
    let detail = `${response.status} ${response.statusText}`;
    try {
      const body = await response.json();
      if (body?.detail) detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* a non-JSON error body keeps the status line above */
    }
    throw new ApiError(response.status, detail);
  }
  return (await response.json()) as T;
}

const qs = (params: Record<string, string | number>) =>
  new URLSearchParams(Object.entries(params).map(([k, v]) => [k, String(v)])).toString();

export const api = {
  targets: (q: string, limit: number, offset: number) =>
    request<{ total: number; limit: number; offset: number; items: TargetItem[] }>(
      `/api/targets?${qs({ q, limit, offset })}`,
    ),
  runs: (target: string) => request<{ target: string; items: RunSummary[] }>(`/api/runs?${qs({ target })}`),
  run: (target: string, run: string) => request<RunDetail>(`/api/run?${qs({ target, run })}`),
  runDocument: <T,>(target: string, run: string, name: string) =>
    request<T>(`/api/run/document?${qs({ target, run, name })}`),
  runText: async (target: string, run: string, name: string, lang: "ko" | "en" = "ko") => {
    const response = await fetch(`/api/run/text?${qs({ target, run, name, lang })}`);
    if (!response.ok) throw new ApiError(response.status, `${response.status}`);
    return response.text();
  },
  evidence: (target: string, run: string, finding_id: string, filename: string) =>
    request<Record<string, any>>(`/api/run/evidence?${qs({ target, run, finding_id, filename })}`),
  scans: () => request<{ items: Scan[] }>("/api/scans"),
  startScan: (payload: Record<string, unknown>) =>
    request<Scan>("/api/scans", { method: "POST", body: JSON.stringify(payload) }),
  scan: (id: string) => request<Scan>(`/api/scans/${id}`),
  stopScan: (id: string) => request<Scan>(`/api/scans/${id}`, { method: "DELETE" }),
};
