// Steering cards for a scope: environment filter, score trend and declining projects, heat map of children × DSOMM dimensions, exports.
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { QueryError, Skeleton } from "./status";
import { Link, useSearchParams } from "react-router-dom";
import { api, download, Env, Heatmap, Instance, OverviewRow, Summary, Trend } from "../api";
import { useScopeUrl, Where } from "./GroupNav";
import { dimension } from "../labels";


type Scope = { instance?: string; namespace?: string; env?: string };
export const scopeQuery = (instance?: string, namespace?: string, env?: string) =>
  new URLSearchParams(Object.entries({ instance, namespace, env }).filter(([, v]) => v) as [string, string][]).toString();

export const ENVS: [Env, string][] = [["prod", "Production"], ["test", "Test"], ["dev", "Développement"], ["none", "Non classés"]];

/** Narrows the page to one environment; the choice lives in ?env= so the other tabs and a shared link keep it. */
export function EnvFilter({ counts }: { counts?: Summary["envs"] }) {
  const [params, setParams] = useSearchParams();
  const env = params.get("env");
  const pick = (v: string | null) => {
    const next = new URLSearchParams(params);
    if (v) next.set("env", v); else next.delete("env");
    setParams(next);
  };
  return (
    <div className="status-filter" role="group" aria-label="Environnement">
      <button type="button" aria-pressed={!env} onClick={() => pick(null)}>Tous <span className="sf-count">{counts?.total ?? "…"}</span></button>
      {ENVS.map(([k, label]) => (
        <button key={k} type="button" aria-pressed={env === k} onClick={() => pick(k)}>{label} <span className="sf-count">{counts?.[k] ?? "…"}</span></button>
      ))}
    </div>
  );
}

const band = (v: number) => (v >= 75 ? "high" : v >= 50 ? "mid" : "low");
const MONTH = new Intl.DateTimeFormat("fr-FR", { month: "short", year: "2-digit" });

export function TrendCard({ instance, namespace, env }: Scope) {
  const qs = scopeQuery(instance, namespace, env);
  const trend = useQuery({ queryKey: ["trend", qs], queryFn: () => api<Trend>(`/projects/trend?${qs}`), staleTime: 60_000 });
  const t = trend.data;
  const pts = t?.months ?? [];
  const W = 680, H = 124, P = 26;
  const x = (i: number) => P + (i / Math.max(1, pts.length - 1)) * (W - 2 * P);
  // The axis spans the data, rounded to tens: on 0-100 a move from 35 to 54 looks flat.
  const lo = pts.length ? Math.max(0, Math.floor((Math.min(...pts.map((m) => m.score)) - 5) / 10) * 10) : 0;
  const hi = pts.length ? Math.min(100, Math.ceil((Math.max(...pts.map((m) => m.score)) + 5) / 10) * 10) : 100;
  const y = (v: number) => P + (1 - (v - lo) / Math.max(1, hi - lo)) * (H - 2 * P);
  const line = pts.map((m, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(m.score).toFixed(1)}`).join("");
  return (
    <section className="card trend" aria-labelledby="trend-title">
      <h2 id="trend-title">Tendance {t?.change && (() => {
        // On the same projects both months: an average whose projects change moves without anybody moving.
        const d = Math.round(t.change.delta), n = t.change.projects;
        return <span className="muted small"><b className={d > 0 ? "t-pass" : d < 0 ? "t-fail" : ""}>{d > 0 ? `+${d}` : d === 0 ? "stable" : d}</b> depuis {MONTH.format(new Date(t.change.since))}, sur {n > 1 ? `les ${n} projets mesurés` : "le projet mesuré"} aux deux dates</span>;
      })()}</h2>
      <p className="card-sub">Score moyen du périmètre, mois par mois, et projets qui ont perdu plus de 5 points en 30 jours</p>
      {pts.length >= 2 ? (
        <svg viewBox={`0 0 ${W} ${H}`} className="trend-chart" role="img"
          aria-label={`Score moyen de ${Math.round(pts[0].score)} à ${Math.round(pts.at(-1)!.score)} sur ${pts.length} mois`}>
          {[lo, hi].map((v) => <g key={v}><line className="grid" x1={P} x2={W - P} y1={y(v)} y2={y(v)} /><text className="axis" x={P - 4} y={y(v) + 3} textAnchor="end">{v}</text></g>)}
          <text className="axis" x={x(0)} y={H - 1} textAnchor="start">{MONTH.format(new Date(pts[0].month))}</text>
          <text className="axis" x={x(pts.length - 1)} y={H - 1} textAnchor="end">{MONTH.format(new Date(pts.at(-1)!.month))}</text>
          <path className="series" d={line} />
          {pts.map((m, i) => <g key={m.month}><circle className="point" cx={x(i)} cy={y(m.score)} r={i === pts.length - 1 ? 4.5 : 3} />
            {/* A hit target bigger than the dot, carrying the tooltip. */}
            <circle cx={x(i)} cy={y(m.score)} r={12} fill="transparent"><title>{`${MONTH.format(new Date(m.month))} : ${Math.round(m.score)}/100 sur ${m.projects} projet${m.projects > 1 ? "s" : ""}`}</title></circle></g>)}
        </svg>
      ) : t && <p className="muted small">{pts.length === 1 ? `Un seul mois d'historique (${Math.round(pts[0].score)}/100) : la courbe apparaît au deuxième mois.` : "Pas encore d'historique mensuel."}</p>}
      {/* Green only when there was something to compare: a new catalogue, or a first month, proves no stability. */}
      {t && (t.declining.length === 0 ? (t.change ? <p className="trend-ok">Aucune baisse mesurée sur 30 jours.</p> : <p className="muted small">Rien de comparable il y a 30 jours.</p>) : (
        <ul className="decl-list">
          {t.declining.map((d) => (
            <li key={`${d.instance}/${d.path}`}>
              <Link to={`/p/${d.instance}/${d.path}`}>{d.path.split("/").at(-1)}</Link>
              <Where instance={d.instance} path={d.path} />
              <span className="decl-delta">{Math.round(d.before)} → {Math.round(d.score)} <b>▼ {Math.round(d.before) - Math.round(d.score)}</b></span>
            </li>
          ))}
        </ul>
      ))}
    </section>
  );
}

/** The overview: one card per child of the scope (workspaces, then groups, then subgroups), the one needing attention first; a click goes
 *  down one level, where the same view starts again. */
export function OverviewCards({ instance, namespace, env, instances }: Scope & { instances: Instance[] }) {
  const scopeUrl = useScopeUrl();
  const qs = scopeQuery(instance, namespace, env);
  const q = useQuery({ queryKey: ["overview", qs], queryFn: () => api<OverviewRow[]>(`/groups/overview?${qs}`), staleTime: 60_000 });
  const rows = q.data ?? [];
  if (q.isError && !q.data) return <QueryError q={q} />;
  // Its place is kept while it loads: the page does not move under the reader.
  if (q.isLoading) return <section className="overview-area"><Skeleton lines={9} label="Chargement de la vue d'ensemble…" /></section>;
  if (rows.length === 0) return null;
  const level = !instance ? "Workspaces" : rows.every((r) => !r.key) ? "Projets" : namespace ? "Sous-groupes" : "Groupes";
  const label = (k: string) => (!instance ? instances.find((i) => i.slug === k)?.name ?? k : k || "Projets du groupe");
  // The group's own projects have no level below: their card opens them in the inventory.
  const target = (k: string) => (!instance ? scopeUrl(k) : k ? scopeUrl(instance, namespace ? `${namespace}/${k}` : k) : `/?${scopeQuery(instance, namespace, env)}&onglet=inventaire`);
  const sorted = [...rows].sort((a, b) => b.immediate - a.immediate || b.overdue - a.overdue || (a.score ?? 101) - (b.score ?? 101));
  return (
    <section className="overview-area" aria-labelledby="overview-title">
      <h2 id="overview-title" className="overview-title">{level} <span className="muted small">{rows.length} · triés par CVE en Immédiat, puis hors délai, puis score</span></h2>
      <ul className="overview-cards">
        {sorted.map((r) => {
          const body = (
            <>
              <strong className="ov-name">{label(r.key)}</strong>
              {/* The score as the dashboard shows it, with its denominator: the measured projects, not a coverage it does not have. */}
              {r.score == null ? <span className="score score-md muted">Jamais analysé</span>
                : <span className={`score score-md band-${band(r.score)}`} style={{ ["--pct" as string]: `${r.score}%` }}>
                  <strong>{Math.round(r.score)}</strong><span className="of">/100</span><span className="gauge" aria-hidden="true" /></span>}
              <span className="muted small">{r.measured} mesuré{r.measured > 1 ? "s" : ""} sur {r.total} projet{r.total > 1 ? "s" : ""}</span>
              <span className="ov-facts">
                {r.immediate > 0 && <span className="badge tone-fail">{r.immediate} CVE en Immédiat</span>}
                {r.overdue > 0 && <span className="badge tone-fail">{r.overdue} CVE hors délai</span>}
                {r.immediate + r.overdue === 0 && (r.vulns_measured > 0 ? <span className="badge tone-pass">aucune CVE urgente</span>
                  : <span className="badge tone-not_applicable" title="Aucun projet n'a de vulnérabilités connues ni de SBOM : on ne sait pas">CVE non mesurées</span>)}
              </span>
            </>
          );
          return <li key={r.key}><Link to={target(r.key)} className="card ov-card">{body}</Link></li>;
        })}
      </ul>
    </section>
  );
}

export function HeatmapCard({ instance, namespace, env, instances }: Scope & { instances: Instance[] }) {
  const scopeUrl = useScopeUrl();
  const qs = scopeQuery(instance, namespace, env);
  const heat = useQuery({ queryKey: ["heatmap", qs], queryFn: () => api<Heatmap>(`/groups/heatmap?${qs}`), staleTime: 60_000 });
  const h = heat.data;
  if (!h || h.rows.length < 2) return null;
  const level = !instance ? "Workspace" : namespace ? "Sous-groupe" : "Groupe";
  const label = (k: string) => (!instance ? instances.find((i) => i.slug === k)?.name ?? k : k || "Projets du groupe");
  const target = (k: string) => (!instance ? scopeUrl(k) : k ? scopeUrl(instance, namespace ? `${namespace}/${k}` : k) : null);
  return (
    <section className="card heat" aria-labelledby="heat-title">
      <h2 id="heat-title">Carte de chaleur</h2>
      <p className="card-sub">Score moyen {!instance ? "de chaque workspace" : namespace ? "de chaque sous-groupe" : "de chaque groupe"} dans chaque dimension DSOMM. <span className="no-print">Cliquez sur un nom pour y descendre.</span></p>
      <div className="heat-scroll">
        <table aria-labelledby="heat-title" className="heat-table">
          <thead><tr><th scope="col">{level}</th>{h.dimensions.map((d) => <th scope="col" key={d} title={d}>{dimension(d)}</th>)}</tr></thead>
          <tbody>
            {/* Weakest first: the row that needs help is the one read first. */}
            {[...h.rows].sort((a, b) => mean(a.cells) - mean(b.cells)).map((r) => {
              const to = target(r.key);
              return (
                <tr key={r.key}>
                  <th scope="row">{to ? <Link to={to}>{label(r.key)}</Link> : label(r.key)}</th>
                  {h.dimensions.map((d) => {
                    const v = r.cells[d];
                    return <td key={d} className={v == null ? "heat-none" : `heat-${band(v)}`} style={v == null ? undefined : { ["--v" as string]: `${v}%` }}>
                      {v == null ? "—" : Math.round(v)}
                    </td>;
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="heat-legend small"><span className="heat-low">moins de 50</span><span className="heat-mid">50 à 74</span><span className="heat-high">75 et plus</span></p>
    </section>
  );
}

const mean = (cells: Record<string, number | null>) => {
  const v = Object.values(cells).filter((x): x is number => x != null);
  return v.length ? v.reduce((s, x) => s + x, 0) / v.length : Infinity;
};

// The list's filters on top of the scope: the CSV holds what the list shows, no more.
const EXPORT_FILTERS = ["q", "below_target", "failed", "stale", "never", "unmeasured", "foundation_missing", "trend", "vuln_coverage"];

export function ExportBar({ instance, namespace, env }: Scope) {
  const [params] = useSearchParams();
  const qs = scopeQuery(instance, namespace, env);
  // The list's filters apply where the list shows, and the button says so: elsewhere, the export is the whole scope.
  const filtered = new URLSearchParams(qs), kept = params.get("onglet") === "inventaire" ? EXPORT_FILTERS.filter((k) => params.get(k)) : [];
  for (const k of kept) filtered.set(k, params.get(k)!);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const get = (detail: boolean) => {
    setBusy(detail ? "detail" : "projets"); setError(null);
    const url = new URLSearchParams(filtered);
    if (detail) url.set("detail", "true");
    download(`/projects/export.csv?${url}`).catch((e) => setError((e as Error).message)).finally(() => setBusy(null));
  };
  return (
    <div className="export-bar" role="group" aria-label="Exports">
      <Link className="btn-soft" to={`/rapport${qs ? `?${qs}` : ""}`}>Ouvrir le rapport</Link>
      <button type="button" className="btn-soft" disabled={!!busy} onClick={() => get(false)}>{busy === "projets" ? "Export…" : `Exporter les projets${kept.length ? " filtrés" : ""} (CSV)`}</button>
      <button type="button" className="btn-soft" disabled={!!busy} onClick={() => get(true)}>{busy === "detail" ? "Export…" : `Exporter les preuves${kept.length ? " des projets filtrés" : ""} (CSV)`}</button>
      {error && <span className="error" role="alert">{error}</span>}
    </div>
  );
}

