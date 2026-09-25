import { TIER_LABEL, type Tier } from "./util";

const ORDER: Tier[] = ["confirmed", "likely", "suspected"];

/** The run page's one loud element: how much of what the engine claimed it
 *  actually proved. The engine's own heuristic score answers a different and
 *  lesser question — how well the run executed — so it does not lead here. */
export default function ProofLadder({ counts }: { counts: Record<Tier, number> }) {
  const total = ORDER.reduce((sum, tier) => sum + (counts[tier] ?? 0), 0);

  if (total === 0) {
    return (
      <div className="ladder">
        <div className="ladder-claim">Nothing proven yet.</div>
        <p className="quiet" style={{ marginTop: 8 }}>
          This run recorded no confirmations. The candidate queue below shows what it explored.
        </p>
      </div>
    );
  }

  const proven = counts.confirmed ?? 0;
  return (
    <div className="ladder">
      <h2 className="ladder-claim" style={{ margin: 0 }}>
        Proved {proven} of {total} claims.
      </h2>
      <div className="ladder-bar" aria-hidden="true">
        {ORDER.flatMap((tier) =>
          Array.from({ length: counts[tier] ?? 0 }, (_, index) => (
            <i key={`${tier}-${index}`} className={tier} />
          )),
        )}
      </div>
      <div className="ladder-key">
        {ORDER.map((tier) => (
          <span key={tier} className={(counts[tier] ?? 0) === 0 ? "nil" : undefined}>
            <b>{counts[tier] ?? 0}</b> {TIER_LABEL[tier]}
          </span>
        ))}
      </div>
    </div>
  );
}
