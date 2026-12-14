// Shared visual vocabulary: score with its coverage, and statuses that never show "unknown" as a failure.
import type { ActivityStatus, CheckStatus, Practices } from "../api";
import { useEffect, type CSSProperties } from "react";

/** A form with unsaved changes: the browser asks before the tab is closed or reloaded. */
export function useUnsaved(dirty: boolean) {
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    addEventListener("beforeunload", warn);
    return () => removeEventListener("beforeunload", warn);
  }, [dirty]);
}
import { brandIcon } from "../lib/branding";

type IconName = "check" | "cross" | "question" | "dash" | "half";

/** A status mark (lib/icons.ts, a fork may redraw it): one stroke icon set, decorative next to the visible label. */
export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="icon" viewBox="0 0 24 24" width="14" height="14" aria-hidden="true" focusable="false">
      {brandIcon(`status.${name}`).map((d) => (
        <path key={d} d={d} fill={name === "half" ? "currentColor" : "none"} stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
      ))}
    </svg>
  );
}

const CHECK: Record<CheckStatus, { label: string; icon: IconName }> = {
  pass: { label: "Validée", icon: "check" },
  fail: { label: "Manquante", icon: "cross" },
  unknown: { label: "Indéterminée", icon: "question" },
  not_applicable: { label: "Sans objet", icon: "dash" },
};

const ACTIVITY: Record<ActivityStatus, { label: string; icon: IconName; tone: CheckStatus }> = {
  implemented: { label: "En place", icon: "check", tone: "pass" },
  partial: { label: "Partielle", icon: "half", tone: "fail" },
  not_implemented: { label: "Absente", icon: "cross", tone: "fail" },
  unknown: { label: "Indéterminée", icon: "question", tone: "unknown" },
  not_applicable: { label: "Sans objet", icon: "dash", tone: "not_applicable" },
  out_of_scope: { label: "Écartée", icon: "dash", tone: "not_applicable" },
};

export function CheckBadge({ status }: { status: CheckStatus }) {
  const s = CHECK[status];
  return (
    <span className={`badge tone-${status}`}>
      <Icon name={s.icon} /> {s.label}
    </span>
  );
}

/** A check's result as an icon only, its label kept for screen readers: for lists where a full badge per line is too loud. */
export function CheckMark({ status }: { status: CheckStatus }) {
  return <span className={`check-mark tone-${status}`}><Icon name={CHECK[status].icon} /><span className="sr-only">{CHECK[status].label} : </span></span>;
}

export function ActivityBadge({ status, toConfirm }: { status: ActivityStatus; toConfirm?: boolean }) {
  const s = ACTIVITY[status];
  return (
    <span className={`badge tone-${s.tone}`}>
      <Icon name={s.icon} /> {s.label}
      {toConfirm && <span className="to-confirm"> · à confirmer</span>}
    </span>
  );
}

const PRACTICE: [keyof Practices, string, IconName, string][] = [
  ["missing", "absente", "cross", "fail"],
  ["partial", "partielle", "half", "amber"],
  ["done", "en place", "check", "pass"],
  ["unknown", "non vérifiée", "question", "unknown"],
];
const plural = (n: number, word: string) => (n > 1 && word !== "en place" ? `${word}s` : word);

/** The practices behind a score, absent first since they are the work left: 17/100 reads as "19 absent out of 23". */
export function PracticeCounts({ p, onMissing }: { p: Practices; onMissing?: () => void }) {
  const missing = Math.round(p.missing);
  const headline = <><strong>{missing}</strong> {plural(missing, "pratique")} {plural(missing, "absente")} sur {Math.round(p.counted)} attendues</>;
  return (
    <div className="practices">
      {onMissing && missing > 0 ? <button type="button" className="link practices-head" onClick={onMissing}>{headline}</button> : <span className="practices-head">{headline}</span>}
      <ul className="practice-chips" aria-label="Pratiques par état">
        {PRACTICE.map(([k, word, icon, tone]) => {
          const n = Math.round(p[k]);
          return <li key={k} className={`badge tone-${tone}`}><Icon name={icon} /> {n} {plural(n, word)}</li>;
        })}
      </ul>
    </div>
  );
}

/** One table cell: how many practices are absent, of how many expected. */
export function PracticeCell({ p }: { p: Practices | null }) {
  if (!p) return <span className="muted small">—</span>;
  return (
    <span className="practice-cell" title={`${p.done} en place, ${p.partial} ${plural(p.partial, "partielle")}, ${p.missing} ${plural(p.missing, "absente")}, ${p.unknown} ${plural(p.unknown, "non vérifiée")}`}>
      <strong className={p.missing ? "tone-text-fail" : "tone-text-pass"}>{p.missing}</strong> {plural(p.missing, "absente")}
      <span className="muted small"> sur {p.counted}{p.partial > 0 && ` · ${p.partial} ${plural(p.partial, "partielle")}`}</span>
    </span>
  );
}

/** Score and coverage always go together: 40/100 at 95 % is not 40/100 at 50 %. */
export function Score({ score, coverage, size = "md" }: { score: number | null; coverage: number | null; size?: "md" | "lg" }) {
  if (score == null) {
    return <span className={`score score-${size} muted`}>{coverage == null ? "Jamais analysé" : "Rien de mesuré"}</span>;
  }
  // The number stays the message; the colour and gauge only reinforce it.
  const band = score >= 75 ? "high" : score >= 50 ? "mid" : "low";
  if (size === "lg") {
    // Ring: circumference 100 on r=15.915, so the dash length is the score itself.
    return (
      <span className={`score-ring band-${band}`}>
        <svg viewBox="0 0 36 36" aria-hidden="true" focusable="false">
          <circle className="track" cx="18" cy="18" r="15.915" />
          <circle className="value" cx="18" cy="18" r="15.915" strokeDasharray={`${score} ${100 - score}`} />
        </svg>
        <span className="ring-label"><strong>{Math.round(score)}</strong><span className="of">/100</span></span>
        <span className="coverage" title="Part des activités réellement mesurées">couverture {Math.round(coverage ?? 0)} %</span>
      </span>
    );
  }
  return (
    <span className={`score score-${size} band-${band}`} style={{ "--pct": `${score}%` } as CSSProperties}>
      <strong>{Math.round(score)}</strong>
      <span className="of">/100</span>
      <span className="gauge" aria-hidden="true" />
      <span className="coverage" title="Part des activités réellement mesurées">couverture {Math.round(coverage ?? 0)} %</span>
    </span>
  );
}

export const RUN_LABEL: Record<string, string> = {
  queued: "En file d'attente", running: "Analyse en cours", succeeded: "Terminée", failed: "Analyse impossible", cancelled: "Annulée",
};
export const TRIGGER: Record<string, string> = { user: "à la demande", webhook: "push sur la branche", nightly: "revue nocturne" };

/** Placeholder rows while data loads (progressive loading), hidden from assistive tech, which hears the status text. */
export function Skeleton({ lines = 4, label = "Chargement…" }: { lines?: number; label?: string }) {
  return (
    <div className="skeleton" role="status">
      <span className="sr-only">{label}</span>
      {Array.from({ length: lines }, (_, i) => <span key={i} className="skeleton-line" aria-hidden="true" style={{ width: `${92 - (i % 3) * 14}%` }} />)}
    </div>
  );
}

export const when = (iso: string | null) =>
  iso ? new Date(iso).toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }) : "—";
