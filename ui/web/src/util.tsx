import type { ReactNode } from "react";

/** Certainty tiers, in the engine's own vocabulary (core/confirmation.py).
 *  Mark density rises with the strength of the evidence behind a claim. */
export type Tier = "confirmed" | "likely" | "suspected";

export const TIER_LABEL: Record<Tier, string> = {
  confirmed: "확인됨",
  likely: "가능성 높음",
  suspected: "미확인",
};

export const TIER_MEANING: Record<Tier, string> = {
  confirmed: "재현 가능한 실행 증거로 확인했습니다.",
  likely: "위험한 흐름은 보였지만 실제 영향은 입증되지 않았습니다.",
  suspected: "단서는 있지만 독립적인 증거가 부족합니다.",
};

export const isTier = (value: unknown): value is Tier =>
  value === "confirmed" || value === "likely" || value === "suspected";

export const fmtTime = (epoch: number | null | undefined): string =>
  epoch ? new Date(epoch * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "";

export const fmtDuration = (ms: number | null | undefined): string => {
  if (ms == null) return "—";
  if (ms < 1000) return `${Math.round(ms)}ms`;
  const seconds = ms / 1000;
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  return `${Math.floor(seconds / 60)}m ${Math.round(seconds % 60)}s`;
};

export const fmtNum = (value: number | null | undefined): string =>
  value == null ? "—" : value.toLocaleString();

/** A target directory name mangles "://", ":" and "/" all into "_", so it cannot be
 *  turned back into a URL. Show it as-is; the true URL comes from the run data. */
export const rawTargetName = (name: string): string => name;

/** Split a target URL into the part that identifies it (path and query) and the
 *  host it lives on. Local lab runs differ only by an ephemeral port, so the
 *  endpoint is what a person actually scans the list for. */
export function splitUrl(url: string | null, fallback: string): { endpoint: string; host: string } {
  if (!url) return { endpoint: fallback, host: "" };
  try {
    const parsed = new URL(url);
    return {
      endpoint: `${parsed.pathname}${parsed.search}` || "/",
      host: parsed.host,
    };
  } catch {
    return { endpoint: url, host: "" };
  }
}

/** Today shows a time, this year a date, anything older the full date. */
export function fmtWhen(epoch: number | null | undefined): string {
  if (!epoch) return "";
  const at = new Date(epoch * 1000);
  const now = new Date();
  const sameDay =
    at.getFullYear() === now.getFullYear() &&
    at.getMonth() === now.getMonth() &&
    at.getDate() === now.getDate();
  if (sameDay) return at.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
  if (at.getFullYear() === now.getFullYear())
    return at.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  return at.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** "1 proven, 2 likely" style summary of a run's confirmation counts. */
export function proofLabel(proof: Record<string, number> | undefined): string {
  if (!proof) return "";
  const parts: string[] = [];
  if (proof.confirmed) parts.push(`확인 ${proof.confirmed}`);
  if (proof.likely) parts.push(`가능성 ${proof.likely}`);
  if (proof.suspected) parts.push(`미확인 ${proof.suspected}`);
  return parts.join("  ");
}

/** The certainty square. Filled for proven, tinted for likely, outline for unproven. */
export function Mark({ tier }: { tier: Tier }) {
  return <i className={`mark ${tier}`} role="img" aria-label={TIER_LABEL[tier]} />;
}

export function State({ value }: { value: string }) {
  if (!value) return null;
  const scanLabels: Record<string, string> = {
    starting: "준비 중", running: "실행 중", stopping: "중지 중",
    completed: "완료", stopped: "중지됨", failed: "실패",
    pass: "통과", fail: "실패",
  };
  const label = isTier(value) ? TIER_LABEL[value] : scanLabels[value] ?? value;
  return <span className={`state ${value.toLowerCase()}`}>{label}</span>;
}

export function Blank({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="blank">
      <strong>{title}</strong>
      {children}
    </div>
  );
}

export function Alarm({ error }: { error: unknown }) {
  if (!error) return null;
  return <div className="alarm">{error instanceof Error ? error.message : String(error)}</div>;
}

export function Record({ value }: { value: unknown }) {
  return <pre className="record">{JSON.stringify(value, null, 2)}</pre>;
}

export function Strip<T extends string>({
  tabs,
  active,
  onSelect,
}: {
  tabs: { id: T; label: string; count?: number }[];
  active: T;
  onSelect: (id: T) => void;
}) {
  return (
    <div className="strip" role="tablist">
      {tabs.map((tab) => (
        <button
          key={tab.id}
          role="tab"
          aria-selected={active === tab.id}
          onClick={() => onSelect(tab.id)}
        >
          {tab.label}
          {tab.count != null && tab.count > 0 && <span className="count"> {tab.count}</span>}
        </button>
      ))}
    </div>
  );
}
