// « Suivi »: what a head of security reads first. Where the scope stands on its CVEs and which way it goes, team by team, who is on what
// cannot wait, and the register that proves it. The report prints the same figures.
import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, download, DtWork, Indicators, Stage, Summary, Tracking, TrackingFigures, UrgentCve } from "../api";
import { useScopeData, Where } from "./GroupNav";
import { Help } from "./Help";
import { QueryError, Skeleton } from "./status";
import { compareBy, SortTh, StatusFilter, useSort } from "./TableTools";
import { Issue } from "./Updates";
import { Due, Response, span } from "./Vulns";

const n = (x: number) => x.toLocaleString("fr-FR");
const plural = (x: number, one: string, many = `${one}s`) => `${n(x)} ${x > 1 ? many : one}`;
/** « +3 », « −14 », « stable ». */
const move = (d: number) => (d ? `${d > 0 ? "+" : "−"}${n(Math.abs(d))}` : "stable");
const day = (iso: string) => new Date(iso).toLocaleDateString("fr-FR", { day: "numeric", month: "long", year: "numeric" });
const pct = (part: number, whole: number) => Math.round((100 * part) / whole);
/** What is worth aiming for, as the report proposes it. */
const GOAL = 90;
const nobody = (s: TrackingFigures["stages"]) => s.none + s.open + s.closed;
const urgent = (s: TrackingFigures["stages"]) => Object.values(s).reduce((a, b) => a + b, 0);

export const useTracking = (qs: string) => useQuery({ queryKey: ["tracking", qs], queryFn: () => api<Tracking>(`/tracking?${qs}`), staleTime: 60_000, placeholderData: keepPreviousData });
const useIndicators = (qs: string) => useQuery({ queryKey: ["indicators", qs], queryFn: () => api<Indicators>(`/indicators?${qs}${qs ? "&" : ""}months=6`), staleTime: 60_000, placeholderData: keepPreviousData });

/** The month in one sentence: what came, what was corrected, what is left. */
function Month({ t }: { t: Tracking }) {
  const { open, open_before, opened, fixed } = t.total;
  if (!t.since) return <p className="report-summary">Aucune CVE n'a encore été suivie dans ce périmètre.</p>;
  if (!t.followed_a_month) return <p className="report-summary"><b>{plural(open, "CVE ouverte", "CVE ouvertes")}</b> aujourd'hui. Suivi commencé le {day(t.since)} : les évolutions se liront après un mois.</p>;
  // Left the lists without being corrected: an accepted risk, a CVE declared not concerned.
  const set_aside = Math.max(0, open_before + opened - fixed - open), d = open - open_before;
  return (
    <p className="report-summary">En 30 jours, <b>{plural(opened, "CVE", "CVE")}</b> {opened > 1 ? "sont arrivées" : "est arrivée"} et <b>{n(fixed)}</b> {fixed > 1 ? "ont été corrigées" : "a été corrigée"}
      {set_aside > 0 && <>, {n(set_aside)} {set_aside > 1 ? "écartées" : "écartée"} (risque accepté ou non concerné)</>}. Il en reste <b>{n(open)}</b> {open > 1 ? "ouvertes" : "ouverte"}
      {d ? <>, <b className={d > 0 ? "t-fail" : "t-pass"}>{n(Math.abs(d))} de {d > 0 ? "plus" : "moins"}</b></> : ", autant qu'il y a un mois"}. Une CVE compte une fois par projet touché.</p>
  );
}

function Tiles({ t, list, chase }: { t: Tracking; list: (filter: string) => string; chase: () => void }) {
  const x = t.total, rate = x.due ? pct(x.on_time, x.due) : null, alone = nobody(x.stages), all = urgent(x.stages);
  const since = (now: number, before: number) => (t.followed_a_month ? `${move(now - before)} en 30 jours` : null);
  const tile = (figure: string, label: React.ReactNode, sub: string) => <><span className="kpi-value">{figure}</span><span className="kpi-label">{label}<span className="kpi-sub">{sub}</span></span></>;
  return (
    <div className="kpis kpis-four" role="group" aria-label="Chiffres clés du suivi">
      <Link to={list("retard=1")} className={`kpi kpi-${x.overdue ? "fail" : "pass"}`}>{tile(n(x.overdue), "Hors délai",
        [since(x.overdue, x.overdue_before), x.oldest && `la plus ancienne depuis ${span((Date.now() - Date.parse(x.oldest)) / 3_600_000)}`].filter(Boolean).join(", ") || "aucune")}</Link>
      <Link to={list("reponse=immediate")} className={`kpi kpi-${x.immediate ? "fail" : "pass"}`}>{tile(n(x.immediate), "À corriger tout de suite",
        x.immediate_fixed ? `corrigées en ${plural(Math.round(x.immediate_days / x.immediate_fixed), "jour")} en moyenne, sur 90 jours` : "aucune corrigée depuis 90 jours")}</Link>
      <div className={`kpi kpi-${rate == null ? "unknown" : rate >= GOAL ? "pass" : "amber"}`}>{tile(rate == null ? "—" : `${rate} %`, <>Corrigées à temps <Help term="a_temps" label="ce taux" /></>,
        rate == null ? "aucune échéance depuis 90 jours" : `${n(x.on_time)} sur ${n(x.due)} en 90 jours, cible ${GOAL} %`)}</div>
      <button type="button" onClick={chase} className={`kpi kpi-${alone ? "amber" : "pass"}`}>{tile(n(alone), "Urgentes sans responsable", all ? `sur ${n(all)} à corriger tout de suite ou hors délai` : "rien d'urgent")}</button>
    </div>
  );
}

const MONTH = new Intl.DateTimeFormat("fr-FR", { month: "short", timeZone: "UTC" }), LONG = new Intl.DateTimeFormat("fr-FR", { month: "long", year: "numeric", timeZone: "UTC" });
/** A round number at or above the highest bar: 1, 2 or 5 times a power of ten. */
const ceiling = (max: number) => { const p = 10 ** Math.floor(Math.log10(Math.max(1, max))); return [1, 2, 5, 10].map((k) => k * p).find((v) => v >= max)!; };

/** Columns per month, one or two series: their value on the last month, the others in the tooltip and the table. */
function Columns({ months, series }: { months: Indicators["months"]; series: { label: string; tone: string; of: (m: Indicators["months"][number]) => number }[] }) {
  const top = ceiling(Math.max(...months.flatMap((m) => series.map((s) => s.of(m)))));
  return (
    <div className="columns" aria-hidden="true">
      <div className="columns-axis">{[top, top / 2, 0].map((v) => <span key={v}>{Number.isInteger(v) ? n(v) : ""}</span>)}</div>
      <ol className="columns-plot">
        {months.map((m, i) => (
          <li key={m.month}>
            <span className="columns-bars">{series.map((s) => <span key={s.label} className={`column ${s.tone}`} style={{ height: `${(100 * s.of(m)) / top}%` }}>{i === months.length - 1 && <b>{n(s.of(m))}</b>}</span>)}</span>
            <span className="columns-month">{MONTH.format(new Date(m.month))}</span>
            <span className="columns-tip"><strong>{LONG.format(new Date(m.month))}</strong>{series.map((s) => <span key={s.label}><i className={s.tone} /><b>{n(s.of(m))}</b> {s.label.toLowerCase()}</span>)}</span>
          </li>
        ))}
      </ol>
    </div>
  );
}

/** What came, what was corrected, what was late at the end of each month: is the scope catching up? */
export function Flow({ months }: { months: Indicators["months"] }) {
  if (months.length < 2) return null;
  return (
    <section className="card flow" aria-labelledby="flow-title">
      <h2 id="flow-title">Mois par mois</h2>
      <p className="card-sub">Les CVE arrivées et corrigées, puis celles hors délai à la fin du mois. Le mois en cours s'arrête aujourd'hui.</p>
      <div className="flow-charts">
        <figure>
          <figcaption>Arrivées et corrections <span className="flow-key"><i className="tone-in" />Arrivées</span> <span className="flow-key"><i className="tone-out" />Corrigées</span></figcaption>
          <Columns months={months} series={[{ label: "Arrivées", tone: "tone-in", of: (m) => m.opened }, { label: "Corrigées", tone: "tone-out", of: (m) => m.fixed }]} />
        </figure>
        <figure>
          <figcaption>Hors délai en fin de mois</figcaption>
          <Columns months={months} series={[{ label: "Hors délai", tone: "tone-late", of: (m) => m.overdue_stock }]} />
        </figure>
      </div>
      <details className="more">
        <summary>Voir les chiffres</summary>
        <table className="vuln-table" aria-label="Arrivées, corrections et retards par mois">
          <thead><tr><th scope="col">Mois</th><th scope="col" className="num">Arrivées</th><th scope="col" className="num">Corrigées</th><th scope="col" className="num">Ouvertes en fin de mois</th><th scope="col" className="num">Hors délai en fin de mois</th></tr></thead>
          <tbody>{months.map((m) => <tr key={m.month}><td>{LONG.format(new Date(m.month))}</td><td className="num">{n(m.opened)}</td><td className="num">{n(m.fixed)}</td><td className="num">{n(m.open_stock)}</td><td className="num">{n(m.overdue_stock)}</td></tr>)}</tbody>
        </table>
      </details>
    </section>
  );
}

type Column = "key" | "open" | "immediate" | "overdue" | "oldest" | "rate" | "alone";
const LEVEL = { instance: ["Par workspace", "Workspace"], group: ["Par équipe", "Groupe"], project: ["Par projet", "Projet"] } as const;

/** Each workspace, group or project with its own figures: the one to call first on top, a click goes down one level. */
export function Teams({ t, instance, namespace, url }: { t: Tracking; instance?: string; namespace?: string; url: (instance: string, namespace?: string) => string }) {
  const { instances } = useScopeData();
  const { sort, toggle } = useSort<Column>({ key: "overdue", dir: "desc" });
  const [title, first] = LEVEL[t.level];
  const label = (k: string) => (t.level === "instance" ? instances.find((i) => i.slug === k)?.name ?? k : t.level === "project" ? k.split("/").at(-1)! : k || "Projets du groupe");
  const value = (r: TrackingFigures & { key: string }, k: Column) => (k === "key" ? label(r.key) : k === "oldest" ? (r.oldest ? -Date.parse(r.oldest) : -Infinity) : k === "rate" ? (r.due ? r.on_time / r.due : 2) : k === "alone" ? nobody(r.stages) : r[k]);
  // The server's order holds between equals: late, then to fix now, then open.
  const rank = new Map(t.rows.map((r, i) => [r.key, i]));
  const rows = [...t.rows].sort(compareBy(sort, value, (a, b) => rank.get(a.key)! - rank.get(b.key)!));
  const th = (k: Column, text: string, num = true) => <SortTh k={k} label={text} sort={sort} onSort={toggle} className={num ? "num" : undefined} />;
  return (
    <section className="card teams" aria-labelledby="teams-title">
      <h2 id="teams-title">{title}</h2>
      <p className="card-sub">Qui appeler en premier.{t.followed_a_month && " Sous les CVE ouvertes, l'écart en 30 jours."} Corrigées à temps : sur 90 jours.{t.level !== "project" && <span className="no-print"> Cliquez sur un nom pour voir le détail.</span>}</p>
      <table aria-labelledby="teams-title" className="vuln-table teams-table">
        <thead><tr>{th("key", first, false)}{th("open", "Ouvertes")}{th("immediate", "Immédiat")}{th("overdue", "Hors délai")}{th("oldest", "Plus gros retard")}{th("rate", "Corrigées à temps")}{th("alone", "Sans responsable")}</tr></thead>
        <tbody>
          {rows.map((r) => {
            const d = r.open - r.open_before, to = t.level === "instance" ? url(r.key) : t.level === "group" && r.key ? url(instance!, namespace ? `${namespace}/${r.key}` : r.key) : t.level === "project" ? `/p/${instance}/${r.key}?vue=vulnerabilites` : null;
            return (
              <tr key={r.key}>
                <td className="cell-main">{to ? <Link to={to}>{label(r.key)}</Link> : label(r.key)}{t.level === "project" && <Where instance={instance} path={r.key} />}</td>
                <td className="num">{n(r.open)}{t.followed_a_month && d !== 0 && <span className="muted small vuln-title">{move(d)}</span>}</td>
                <td className="num">{r.immediate ? <strong>{n(r.immediate)}</strong> : <span className="muted">0</span>}</td>
                <td className="num">{r.overdue ? <span className="badge tone-fail">{n(r.overdue)}</span> : <span className="muted">0</span>}</td>
                <td className="num">{r.oldest ? span((Date.now() - Date.parse(r.oldest)) / 3_600_000) : <span className="muted">—</span>}</td>
                <td className="num">{r.due ? <>{pct(r.on_time, r.due)} %<span className="muted small vuln-title">{n(r.on_time)} sur {n(r.due)}</span></> : <span className="muted">—</span>}</td>
                <td className="num">{nobody(r.stages) ? <strong>{n(nobody(r.stages))}</strong> : <span className="muted">0</span>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {t.row_count > t.rows.length && <p className="muted small">Les {t.rows.length} premiers sur {n(t.row_count)}, les plus en retard d'abord.</p>}
    </section>
  );
}

const HOLDER: Record<Stage, [string, string, string]> = {
  none: ["Personne", "tone-fail", "Aucune issue GitLab ouverte depuis Periskope"],
  open: ["Sans responsable", "tone-warn", "Une issue est ouverte, personne ne se l'est attribuée"],
  taken: ["Prise en charge", "tone-info", "Quelqu'un s'est attribué l'issue"],
  mr: ["Merge request en cours", "tone-pass", "Une merge request est liée à l'issue"],
  closed: ["Issue fermée trop tôt", "tone-fail", "L'issue est fermée, mais la version qui tourne porte toujours la CVE"],
  unread: ["Issue ouverte", "tone-muted", "GitLab ne montre pas cette issue au compte de Periskope : on ne sait pas qui s'en occupe"],
};
type Who = "" | "nobody" | "taken" | "mr" | "closed";

/** What cannot wait, line by line, with who is on it: the list a head of security goes through. */
function Chase({ qs, t, who, late, set }: { qs: string; t: Tracking; who: Who; late: boolean; set: (changes: Record<string, string | null>) => void }) {
  const pages = useInfiniteQuery({
    queryKey: ["tracking-urgent", qs, who, late],
    queryFn: ({ pageParam }) => api<{ items: UrgentCve[]; next_offset: number | null }>(`/tracking/urgent?${new URLSearchParams([...new URLSearchParams(qs), ...(who ? [["who", who]] : []), ...(late ? [["late", "true"]] : []), ["offset", String(pageParam)], ["limit", "20"]])}`),
    initialPageParam: 0, getNextPageParam: (last) => last.next_offset ?? undefined, placeholderData: keepPreviousData,
  });
  const s = t.total.stages, rows = pages.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <section className="card chase no-print" aria-labelledby="chase-title" id="a-relancer">
      <h2 id="chase-title" tabIndex={-1}>À relancer</h2>
      <p className="card-sub">Chaque CVE à corriger tout de suite ou hors délai, projet par projet, la plus en retard d'abord. Qui s'en occupe vient de l'issue GitLab ouverte depuis Periskope, relue toutes les heures.</p>
      <div className="todo-tools">
        <StatusFilter<Who> label="Qui s'en occupe" value={who} onChange={(v) => set({ qui: v || null })} options={[
          { value: "", label: "Toutes", count: urgent(s) }, { value: "nobody", label: "Sans responsable", count: nobody(s) }, { value: "taken", label: "Prises en charge", count: s.taken },
          { value: "mr", label: "Merge request en cours", count: s.mr }, ...(s.closed || who === "closed" ? [{ value: "closed" as const, label: "Issue fermée trop tôt", count: s.closed }] : [])]} />
        <button type="button" className="chip" aria-pressed={late} onClick={() => set({ retard: late ? null : "1" })}>Hors délai seulement{late ? " ✕" : ""}</button>
      </div>
      {pages.isError ? <QueryError q={pages} /> : !pages.data ? <Skeleton lines={6} label="Chargement des CVE à relancer…" /> : rows.length === 0
        ? <p className="muted">{who || late ? <>Rien pour ces filtres. <button type="button" className="link" onClick={() => set({ qui: null, retard: null })}>Effacer les filtres</button></> : "Rien d'urgent ni en retard."}</p> : (
        <table aria-labelledby="chase-title" className="vuln-table chase-table">
          <thead><tr><th scope="col">CVE</th><th scope="col">Projet</th><th scope="col">Échéance</th><th scope="col">Qui s'en occupe</th><th scope="col">Issue GitLab</th></tr></thead>
          <tbody>
            {rows.map((r) => {
              const [label, tone, why] = HOLDER[r.stage];
              return (
                <tr key={`${r.instance}/${r.path}/${r.key}`}>
                  <td className="cell-main"><Link to={`/vulnerabilites/cve/${encodeURIComponent(r.key)}`} className="vuln-key vuln-id">{r.key}</Link>{r.title && r.title !== r.key && <span className="muted small vuln-title">{r.title}</span>}</td>
                  <td><Link to={`/p/${r.instance}/${r.path}?vue=vulnerabilites`}>{r.path.split("/").at(-1)}</Link><Where instance={r.instance} path={r.path} /></td>
                  <td><Response r={r.response} />{r.deadline_at && <span className="vuln-title"><Due at={Date.parse(r.deadline_at)} /></span>}</td>
                  <td><span className={`badge ${tone}`} title={why}>{label}</span>{!!r.issue?.assignees?.length && <span className="small vuln-title">{r.issue.assignees.map((a) => `@${a}`).join(", ")}</span>}</td>
                  <td>{r.issue || r.can_issue ? <Issue cve={r.key} instance={r.instance} path={r.path} made={r.issue} can /> : <span className="muted">—</span>}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {pages.hasNextPage && <p><button type="button" className="link" disabled={pages.isFetchingNextPage} onClick={() => pages.fetchNextPage()}>{pages.isFetchingNextPage ? "Chargement…" : "Afficher la suite"}</button></p>}
    </section>
  );
}

/** What these figures do not see: said beside them, or their silence reads as good news. */
function Blind({ s, dt, qs }: { s?: Summary; dt?: DtWork; qs: string }) {
  const to = (view: string) => `/vulnerabilites?${new URLSearchParams([...new URLSearchParams(view), ...new URLSearchParams(qs)])}`;
  const unmeasured = s ? s.vuln_coverage.unmeasured + s.vuln_coverage.blind : 0;
  const said = [
    unmeasured > 0 && <Link key="b" to={to("vue=cve&couverture=blind")}>{plural(unmeasured, "projet")} sur {n(s!.total)} dont les CVE ne sont pas connues</Link>,
    !!dt?.no_sbom?.length && <Link key="s" to={to("vue=versions")}>{plural(dt.no_sbom.length, "brique livrée", "briques livrées")} sans SBOM</Link>,
    !!dt?.expired_exceptions && <Link key="e" to={to("vue=exceptions")}>{plural(dt.expired_exceptions, "risque accepté", "risques acceptés")} dont la date est passée</Link>,
    !!dt?.stale_sources?.length && <Link key="n" to={to("vue=cve")}>{dt.stale_sources.map((x) => x.name).join(", ")} plus à jour depuis deux jours</Link>,
  ].filter(Boolean);
  if (!said.length) return null;
  return <p className="notice blind"><strong>Ce que ces chiffres ne voient pas :</strong> {said.map((x, i) => <span key={i}>{i > 0 && ", "}{x}</span>)}.</p>;
}

/** The view of a scope. `url`: the same view one level down. */
export function TrackingView({ qs, instance, namespace, summary, dt }: { qs: string; instance?: string; namespace?: string; summary?: Summary; dt?: DtWork }) {
  const [params, setParams] = useSearchParams();
  const t = useTracking(qs), i = useIndicators(qs);
  const [busy, setBusy] = useState(false), [error, setError] = useState<string | null>(null);
  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    setParams(next);
  };
  const who = (params.get("qui") ?? "") as Who;
  const url = (inst: string, ns?: string) => `/vulnerabilites?${new URLSearchParams(Object.entries({ vue: "suivi", instance: inst, namespace: ns, env: params.get("env") }).filter(([, v]) => v) as [string, string][])}`;
  const save = () => { setBusy(true); setError(null); download(`/tracking/register.csv?${qs}`).catch((e) => setError((e as Error).message)).finally(() => setBusy(false)); };
  if (t.isError) return <QueryError q={t} />;
  if (!t.data) return <Skeleton lines={14} label="Chargement du suivi…" />;
  return (
    <div className="tracking" aria-busy={t.isPlaceholderData || undefined}>
      <p className="on-paper">Suivi des CVE au {day(new Date().toISOString())}</p>
      <Month t={t.data} />
      {t.data.since && <Tiles t={t.data} list={(filter) => `/vulnerabilites?${new URLSearchParams([["vue", "cve"], ...new URLSearchParams(filter), ...new URLSearchParams(qs)])}`}
        chase={() => { set({ qui: "nobody" }); requestAnimationFrame(() => { const h = document.getElementById("chase-title"); h?.scrollIntoView?.({ block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" }); h?.focus({ preventScroll: true }); }); }} />}
      <Blind s={summary} dt={dt} qs={qs} />
      {i.isError ? <QueryError q={i} /> : i.data && <Flow months={i.data.months} />}
      {t.data.rows.length > 0 && <Teams t={t.data} instance={instance} namespace={namespace} url={url} />}
      {t.data.since && <Chase qs={qs} t={t.data} who={who} late={params.get("retard") === "1"} set={set} />}
      <p className="tracking-out no-print">
        <button type="button" className="btn-soft" disabled={busy} onClick={save}>{busy ? "Export…" : "Exporter le registre (CSV)"}</button>
        <button type="button" className="btn-soft" onClick={() => window.print()}>Imprimer ce suivi</button>
        <span className="muted small">Le registre donne chaque CVE suivie, ouverte ou fermée : ses dates, son échéance, son issue et son responsable.</span>
        {error && <span className="error" role="alert">{error}</span>}
      </p>
    </div>
  );
}
