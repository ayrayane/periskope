// Shared visual vocabulary: score with its coverage, and statuses that never show "unknown" as a failure.
import { ApiError, type ActivityStatus, type CheckStatus, type Practices } from "../api";
import { useQueryClient } from "@tanstack/react-query";
import { Component, useEffect, type CSSProperties, type ReactNode } from "react";
import { Link } from "react-router-dom";

/** A form with unsaved changes: asked before the tab is closed or reloaded, and before a link of the page leaves it. */
export function useUnsaved(dirty: boolean) {
  useEffect(() => {
    if (!dirty) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    // In the capture phase, before the router takes the click.
    const leave = (e: MouseEvent) => {
      const a = (e.target as Element | null)?.closest?.("a[href]");
      if (!a || a.getAttribute("target") === "_blank" || e.ctrlKey || e.metaKey || e.shiftKey || window.confirm("Quitter sans enregistrer vos modifications ?")) return;
      e.preventDefault(); e.stopPropagation();
    };
    addEventListener("beforeunload", warn);
    document.addEventListener("click", leave, true);
    return () => { removeEventListener("beforeunload", warn); document.removeEventListener("click", leave, true); };
  }, [dirty]);
}
import { brandIcon } from "../lib/branding";

/** A page that cannot show: most often a tab left open while a new version was installed, whose files are no longer there. */
export class PageGuard extends Component<{ path: string; children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) { return { error }; }
  componentDidUpdate(before: { path: string }) { if (this.state.error && before.path !== this.props.path) this.setState({ error: null }); }
  render() {
    const e = this.state.error;
    if (!e) return this.props.children;
    const stale = /dynamically imported module|module script|preload/i.test(e.message);
    return <div className="empty" role="alert"><h1 tabIndex={-1}>Cette page n'a pas pu s'afficher</h1>
      <p>{stale ? "Une nouvelle version de Periskope a sans doute été installée, ou la connexion est coupée. Rechargez la page." : "Rechargez la page. Si cela recommence, transmettez le détail à l'administrateur de Periskope."}</p>
      {!stale && <p className="muted small mono">{e.message}</p>}
      <button type="button" className="primary" onClick={() => location.reload()}>Recharger la page</button></div>;
  }
}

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

const ACTIVITY: Record<ActivityStatus, { label: string; icon: IconName; tone: CheckStatus | "amber" }> = {
  implemented: { label: "En place", icon: "check", tone: "pass" },
  partial: { label: "Partielle", icon: "half", tone: "amber" },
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
      {toConfirm && <span className="to-confirm" title="Déduite d'un indice (nom de fichier ou de job), pas d'une preuve : à confirmer par l'équipe."> · à confirmer</span>}
    </span>
  );
}

const PRACTICE: [keyof Practices, string, IconName, string][] = [
  ["missing", "absente", "cross", "fail"],
  ["partial", "partielle", "half", "amber"],
  ["done", "en place", "check", "pass"],
  ["unknown", "indéterminée", "question", "unknown"],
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
    <span className="practice-cell" title={`${p.done} en place, ${p.partial} ${plural(p.partial, "partielle")}, ${p.missing} ${plural(p.missing, "absente")}, ${p.unknown} ${plural(p.unknown, "indéterminée")}`}>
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
        <span className="coverage" title="Part des pratiques que Periskope a pu vérifier">couverture {Math.round(coverage ?? 0)} %</span>
      </span>
    );
  }
  return (
    <span className={`score score-${size} band-${band}`} style={{ "--pct": `${score}%` } as CSSProperties}>
      <strong>{Math.round(score)}</strong>
      <span className="of">/100</span>
      <span className="gauge" aria-hidden="true" />
      <span className="coverage" title="Part des pratiques que Periskope a pu vérifier">couverture {Math.round(coverage ?? 0)} %</span>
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

const RELATIVE = new Intl.RelativeTimeFormat("fr", { numeric: "auto" });
/** « il y a 3 jours », « hier », « il y a 5 heures »: freshness read at a glance, the exact date in the title. */
export const ago = (iso: string) => {
  const at = new Date(iso), hours = (at.getTime() - Date.now()) / 3_600_000;
  if (Math.abs(hours) < 1) return "il y a moins d'une heure";
  // Days by the calendar: yesterday at 01:00 is « hier », thirty-nine hours later too.
  const midnight = (d: Date) => new Date(d).setHours(0, 0, 0, 0);
  return Math.abs(hours) < 24 ? RELATIVE.format(Math.round(hours), "hour") : RELATIVE.format(Math.round((midnight(at) - midnight(new Date())) / 86_400_000), "day");
};

/** The state of a measured project: up to date, or how old its last success is once a nightly run has been missed. */
export function Freshness({ at }: { at: string | null }) {
  if (!at) return <span className="muted small">—</span>;
  const days = (Date.now() - Date.parse(at)) / 86_400_000;
  return <time dateTime={at} title={`Dernière analyse réussie : ${when(at)}`} className={days > 2 ? "badge tone-warn" : "muted small"}>{days > 2 ? `il y a ${Math.round(days)} j` : "à jour"}</time>;
}

/** A page that does not exist, or not in the reader's scope: a heading (the tab title follows it) and the way back. */
export function NotFound({ why = "Cette adresse ne mène à aucune page." }: { why?: string }) {
  return <article><header className="page-head banner"><h1 tabIndex={-1}>Page introuvable</h1><p>{why} <Link to="/">Revenir au tableau de bord</Link></p></header></article>;
}

/** A read that failed: what happened and, when trying again can help (server or network, not a refusal), the button to do so. */
export function QueryError({ q }: { q: { error: unknown; refetch: () => unknown; isFetching: boolean } }) {
  const e = q.error as Error;
  const client = useQueryClient();
  const retry = !(e instanceof ApiError) || e.status === 0 || e.status >= 500;
  // An outage rarely hits one block alone: one click asks again for everything the page is missing.
  const again = () => { void q.refetch(); void client.refetchQueries({ type: "active", predicate: (x) => x.state.status === "error" }, { cancelRefetch: false }); };
  return <p className="error" role="alert">{e.message}{retry && <> <button type="button" className="link" disabled={q.isFetching} onClick={again}>{q.isFetching ? "Nouvel essai…" : "Réessayer"}</button></>}</p>;
}
