// Dashboard of a scope in three tabs: Mesure (where it stands, what to do, where to look), Inventaire (the projects, by environment),
// Analyse (why: shared fixes, groups against dimensions, absent practices).
// Tab, environment and filters live in the URL so a link can be shared.
import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, Check, copyText, DEMO, DtWork, Instance, meQuery, ProjectRow, Summary } from "../api";
import GroupNav, { ScopeCrumbs, useScopeData } from "../components/GroupNav";
import { Help } from "../components/Help";
import { ENVS, EnvFilter, ExportBar, HeatmapCard, OverviewCards, scopeQuery, TrendCard } from "../components/Pilot";
import { Freshness, NotFound, PracticeCell, QueryError, Score, Skeleton, when } from "../components/status";
import Radar from "../components/Radar";
import { compareBy, SortTh, useSort, useUrlSearch } from "../components/TableTools";
import { dimension, practice } from "../labels";
import { FAMILIES, FamilyIcon, familySlot } from "../components/Dsomm";
import { DtNotice } from "../components/Dtrack";
import { UpdatesCard } from "../components/Updates";
import { span } from "../components/Vulns";
import Welcome, { useWelcome } from "../components/Welcome";

type Sort = "name" | "score" | "last_run";
// What moves at a low maturity: the level-1 foundation, the trend, and what is not measured at all.
// "Below target" says nothing when nearly every project is below it.
const FILTERS = [
  ["foundation_missing", "true", "Socle niveau 1 incomplet"],
  ["trend", "up", "En progrès sur 30 jours"],
  ["trend", "down", "En recul sur 30 jours"],
  ["unmeasured", "true", "Non mesurés"],
] as const;
// The first tab is the one Periskope opens on, with no `onglet` in the address: the figures first, the list a click away.
const TABS = [["mesure", "Mesure"], ["inventaire", "Inventaire"], ["analyse", "Analyse"]] as const;
type Tab = (typeof TABS)[number][0];

const LIST_PARAMS = new Set(["instance", "namespace", "env", "q", "below_target", "failed", "stale", "never", "unmeasured",
  "foundation_missing", "trend", "vuln_coverage", "sort", "dir"]);

export default function Portfolio() {
  const [params, setParams] = useSearchParams();
  const sort = (params.get("sort") as Sort) ?? "name";
  // Only the list's own filters: the page's address also carries tabs and comparisons, which the API refuses.
  const query = new URLSearchParams([...params].filter(([k]) => LIST_PARAMS.has(k)));
  query.set("limit", "50");
  const projects = useInfiniteQuery({
    queryKey: ["projects", query.toString()],
    queryFn: ({ pageParam, signal }) => {
      const q = new URLSearchParams(query);
      if (pageParam) q.set("cursor", pageParam);
      return api<{ items: ProjectRow[]; next_cursor: string | null }>(`/projects?${q}`, { signal });
    },
    initialPageParam: "",
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    // Coming back keeps the list for 30 s. Every page stays: dropping the first ones made the top of a long list vanish.
    staleTime: 30_000,
    placeholderData: keepPreviousData,
  });
  const rows = projects.data?.pages.flatMap((p) => p.items) ?? [];
  const scroller = useRef<HTMLDivElement>(null);
  // Rows wrap on a phone: each one is measured instead of assumed 56 px high.
  const virtual = useVirtualizer({ count: rows.length, getScrollElement: () => scroller.current, estimateSize: () => 64, overscan: 10 });
  const items = virtual.getVirtualItems();
  const lastIndex = items.at(-1)?.index ?? 0;
  const { hasNextPage, isFetchingNextPage, fetchNextPage } = projects;
  useEffect(() => {
    if (lastIndex >= rows.length - 5 && hasNextPage && !isFetchingNextPage) fetchNextPage();
  }, [lastIndex, rows.length, hasNextPage, isFetchingNextPage, fetchNextPage]);

  const set = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: key === "q" });
  };
  const [search, setSearch] = useUrlSearch(params.get("q") ?? "", (q) => set("q", q));
  // Names read A to Z first, scores and dates highest first; a second click on the same column reverses it.
  const usual = (key: Sort) => (key === "name" ? "asc" : "desc");
  const dir = params.get("dir") === "asc" || params.get("dir") === "desc" ? params.get("dir") : usual(sort);
  const sortBy = (key: Sort) => {
    const next = new URLSearchParams(params);
    const d = sort === key ? (dir === "asc" ? "desc" : "asc") : usual(key);
    if (key === "name") next.delete("sort"); else next.set("sort", key);
    if (d === usual(key)) next.delete("dir"); else next.set("dir", d);
    setParams(next, { replace: true });
  };
  const sortHeader = (key: Sort, label: string) => (
    <div role="columnheader" aria-sort={sort === key ? (dir === "asc" ? "ascending" : "descending") : "none"}>
      <button type="button" className="sort" onClick={() => sortBy(key)}>
        {label}<span className="th-arrow" aria-hidden="true">{sort === key ? (dir === "asc" ? "↑" : "↓") : "↕"}</span>
      </button>
    </div>
  );


  const instance = params.get("instance") ?? undefined, namespace = params.get("namespace") ?? undefined, env = params.get("env") ?? undefined;
  const scopeQs = scopeQuery(instance, namespace, env);
  const summary = useQuery({ queryKey: ["projects-summary", scopeQs], queryFn: () => api<Summary>(`/projects/summary?${scopeQs}`), staleTime: 30_000, placeholderData: keepPreviousData });
  const dtWork = useQuery({ queryKey: ["dt-work", scopeQs], queryFn: () => api<DtWork>(`/dt/work?${scopeQs}`), staleTime: 60_000 }), dt = dtWork.data;
  const { instances, groups, groupsRead } = useScopeData();
  const inst = instances.find((i) => i.slug === instance);
  const title = namespace ? namespace.split("/").at(-1)! : inst?.name ?? (instance && instances.length ? instance : instance ? "" : "Tableau de bord");
  const gitlabUrl = inst && `${inst.url.replace(/\/$/, "")}/${namespace ?? ""}`;
  const s = summary.data;
  const on = (key: string, value: string) => params.get(key) === value;
  const tab: Tab = TABS.find(([k]) => k === params.get("onglet"))?.[0] ?? TABS[0][0];
  // A tab's URL; from a figure, with the one filter that lists the projects behind it.
  const tabUrl = (key: Tab, filter?: Record<string, string>) => {
    const next = new URLSearchParams(params);
    if (key === TABS[0][0]) next.delete("onglet"); else next.set("onglet", key);
    // From a figure: only what it counts, not what was typed in the list before.
    if (filter) {
      next.delete("q");
      for (const [k] of FILTERS) next.delete(k);
      for (const [k, v] of Object.entries(filter)) next.set(k, v);
    }
    return `?${next}`;
  };
  const tile = (to: string, tone: string, figure: string, label: string, sub: string) => (
    <Link to={to} className={`kpi kpi-${tone}`}>
      <span className="kpi-value">{figure}</span>
      <span className="kpi-label">{label}<span className="kpi-sub">{sub}</span></span>
    </Link>
  );
  // Rights still being read (the banner says so): an empty list is not yet « nothing in your scope ».
  const me = useQuery(meQuery);
  const [welcome, setWelcome] = useWelcome();
  const reading = !!me.data?.pending?.length && !me.data.reads_all;
  const READING = "Vos droits GitLab sont encore en lecture : vos projets apparaîtront ici d'eux-mêmes.";
  const nothing = s?.total === 0 && <p className="empty">{reading ? READING : env ? "Aucun projet dans cet environnement." : "Aucun projet dans votre périmètre. Vous voyez les projets dont vous êtes membre dans GitLab."}</p>;

  const overdue = Object.values(s?.vulns?.overdue ?? {}).reduce((a, b) => a + b, 0);
  // The work a lead has to hand out, most urgent first; a line appears only when there is something behind it, and never repeats a tile.
  const work = (!s ? [] : [
    [s.vulns?.by_response.immediate ?? 0, "Vulnérabilités à corriger tout de suite", `Exploitées ou très probablement exploitées, en prod : ${s.vulns?.sla_hours.immediate ? span(s.vulns.sla_hours.immediate) : "7 j"} pour corriger${s.vulns?.overdue.immediate ? `, ${s.vulns.overdue.immediate} déjà hors délai` : ""}`, `/vulnerabilites?reponse=immediate&${scopeQs}`],
    [overdue, "Vulnérabilités hors délai", "Leur délai de correction est passé", `/vulnerabilites?retard=1&${scopeQs}`],
    [dt?.no_sbom?.length ?? 0, "Déployées sans SBOM", "Ce qui tourne sans SBOM dans Dependency-Track : son zéro CVE ne prouve rien", `/vulnerabilites?vue=versions&${scopeQs}`],
    [dt?.by_tag?.length ?? 0, "Déployées par tag", "Déployées par tag et non par digest : l'image peut changer sans que le SBOM suive", `/vulnerabilites?vue=versions&${scopeQs}`],
    [dt?.expired_exceptions ?? 0, "Exceptions expirées", "Risques acceptés dont l'échéance est passée : à revoir avec le référent et le RSSI", `/vulnerabilites?vue=exceptions&${scopeQs}`],
    [dt?.stale_sources?.length ?? 0, "Sources de CVE pas à jour", `Plus de 2 jours sans mise à jour (${dt?.stale_sources?.map((x) => x.name).join(", ")}) : les nouvelles CVE ne sont plus signalées`, `/vulnerabilites?${scopeQs}`],
    [s.declining, "En recul sur 30 jours", "Projets dont le score a baissé depuis un mois", tabUrl("inventaire", { trend: "down" })],
    [dt?.no_purl?.length ?? 0, "Composants sans identifiant de paquet", "Sans purl, Dependency-Track ne les rapproche d'aucune CVE. Souvent des composants internes, à vérifier", `/vulnerabilites?vue=versions&${scopeQs}`],
  ] as [number, string, string, string][]).filter(([n]) => n > 0);
  const workCard = (
    <section className="card work" aria-labelledby="work-title">
      <h2 id="work-title">Travail à faire</h2>
      <p className="card-sub">Ce qui demande une action dans ce périmètre, le plus urgent d'abord. Une CVE compte une fois par projet touché. Chaque ligne ouvre la liste concernée.
        {s?.vulns && <> <Link to={`/vulnerabilites?${new URLSearchParams([["vue", "suivi"], ...new URLSearchParams(scopeQs)])}`}>Voir qui est en retard, équipe par équipe</Link></>}</p>
      {work.length === 0 ? <p className="trend-ok">Rien à signaler.</p> : (
        <ul className="work-list">
          {work.map(([n, label, sub, to]) => (
            <li key={label}><Link to={to}><strong>{n}</strong><span>{label}<span className="kpi-sub muted">{sub}</span></span><span aria-hidden="true">›</span></Link></li>
          ))}
        </ul>
      )}
    </section>
  );

  const mesure = (
    <>
      <div className="kpis" aria-label="Chiffres clés" role="group">
        <div className="kpi kpi-score">
          {s ? <Score score={s.score} coverage={s.coverage} size="lg" /> : <span className="score score-lg muted">—</span>}
          <span className="kpi-label">Score moyen <Help term="score" label="le score" /><br />{s ? `${s.measured} mesuré${s.measured > 1 ? "s" : ""} sur ${s.total}` : "– mesurés sur –"}</span>
        </div>
        {/* Green only when no evaluated project misses its foundation: a green 0 would read as good news. The count to complete is the filter's. */}
        {tile(tabUrl("inventaire", { foundation_missing: "true" }), !s?.measured ? "unknown" : s.foundation_missing === 0 ? "pass" : s.foundation_ok === 0 ? "fail" : "amber",
          s ? `${s.foundation_ok}` : "—", "Socle niveau 1 complet",
          !s ? "– à compléter sur – mesurés" : s.foundation_ok === 0 && s.measured ? `aucun des ${s.measured} projets mesurés : ${s.foundation_missing} à compléter` : `${s.foundation_missing} à compléter sur ${s.measured} mesurés`)}
        {tile(tabUrl("inventaire", { trend: "up" }), "accent", s?.compared ? `${s.improving}` : "—", "En progrès sur 30 jours",
          s?.compared ? `${s.declining} en recul` : !s ? "– en recul" : "rien de comparable il y a 30 jours")}
        {tile(tabUrl("analyse"), "fail", s?.practices ? `${Math.round(s.practices.missing)}` : "—", "Pratiques absentes par projet",
          s?.practices ? `en moyenne, sur ${Math.round(s.practices.counted)} attendues` : !s ? "en moyenne, sur – attendues" : "aucun projet analysé")}
        {tile(tabUrl("inventaire", { unmeasured: "true" }), "unknown", s ? `${s.unmeasured}` : "—", "Non mesurés",
          s ? `${s.never} jamais analysé${s.never > 1 ? "s" : ""} · ${s.failed} en échec` : "– jamais analysés · – en échec")}
      </div>
      {nothing}
      <DtNotice />
      {dtWork.isError && <QueryError q={dtWork} />}
      {/* Where it stands, then what to do, then where to look: one card per workspace, group or subgroup, the most urgent first. */}
      {dt?.configured && (!s || s.total > 0) && <UpdatesCard qs={new URLSearchParams(scopeQs)} />}
      {s && s.total > 0 && workCard}
      <OverviewCards instance={instance} namespace={namespace} env={env} instances={instances} />
      {s && s.total > 0 && (
        <div className="dash">
          <section className="card wide" aria-labelledby="dims-title">
            <h2 id="dims-title">Profil DSOMM du périmètre</h2>
            <p className="card-sub">Score moyen de vos projets dans chaque dimension du référentiel</p>
            <div className="wide-body">
              <Radar title="Score moyen par dimension" axes={Object.keys(s.dimensions).sort()} series={[{ label: "Moyenne du périmètre", values: s.dimensions, tone: "main" }]} />
              <ul className="dim-list">
                {Object.entries(s.dimensions).sort().map(([d, v]) => (
                  <li key={d} className={`fam-${familySlot(d)}`}>
                    <FamilyIcon dim={d} size={32} />
                    <span className="gap-name" title={d}>{dimension(d)}</span>
                    <span className="gap-bar" aria-hidden="true"><span style={{ width: `${v}%` }} /></span>
                    <span className="gap-pct">{Math.round(v)}</span>
                  </li>
                ))}
              </ul>
            </div>
          </section>
          <Distribution s={s} />
          <TrendCard instance={instance} namespace={namespace} env={env} />
          <Watch s={s} instances={instances} />
        </div>
      )}
    </>
  );

  const analyse = nothing || (!s ? summary.isLoading && <Skeleton lines={8} label="Chargement de l'analyse…" /> : (
    <div className="dash analyse">
      <Levers gaps={s.gaps} />
      <div className="heat-area"><HeatmapCard instance={instance} namespace={namespace} env={env} instances={instances} /></div>
      <Gaps gaps={s.gaps} />
    </div>
  ));

  const filtered = !!params.get("q") || FILTERS.some(([k]) => params.has(k));
  const inventaire = (
    <section className="my-projects" aria-labelledby="my-projects-title">
      <h2 id="my-projects-title">{filtered ? "Projets filtrés" : s && s.envs.total <= 15 ? "Mes projets" : "Tous les projets du périmètre"} <span className="muted small">{!s ? "" : filtered ? (projects.isSuccess ? `${rows.length}${projects.hasNextPage ? " et plus" : ""} sur ${s.total}` : "") : s.total}</span></h2>
      {env === "none" && <p className="muted small">Ces projets ne portent aucun des topics <span className="mono">prod</span>, <span className="mono">test</span> ou <span className="mono">dev</span>. Ajoutez-en un dans GitLab (Paramètres › Général › Topics) : le projet est classé à la synchronisation suivante.</p>}
      <form className="filters" role="search" onSubmit={(e) => e.preventDefault()}>
        <label className="search">
          <span>Projet</span>
          <input type="search" autoComplete="off" spellCheck={false} placeholder="portail, api-gateway…" value={search} onChange={(e) => setSearch(e.target.value)} />
        </label>
        {FILTERS.map(([key, value, label]) => (
          <label key={`${key}=${value}`} className="chip">
            <input type="checkbox" checked={on(key, value)} onChange={(e) => set(key, e.target.checked ? value : null)} />
            {label}
          </label>
        ))}
      </form>

      {projects.isError && <QueryError q={projects} />}
      {projects.isLoading && <Skeleton lines={6} label="Chargement des projets…" />}
      {projects.isSuccess && rows.length === 0 && filtered ? (
        <p className="empty">Aucun projet ne correspond à ces filtres. <button type="button" className="link" onClick={() => {
          const next = new URLSearchParams(params);
          for (const [k] of FILTERS) next.delete(k);
          next.delete("q");
          setSearch("");
          setParams(next);
          document.querySelector<HTMLInputElement>(".filters input[type=search]")?.focus();
        }}>Effacer les filtres</button></p>
      ) : projects.isSuccess && rows.length === 0 && (
        <p className="empty">{env && env !== "none"
          ? `Aucun projet ne correspond avec le topic « ${env} ». Les topics GitLab sont relus à chaque synchronisation.`
          : reading ? READING : "Aucun projet dans votre périmètre ne correspond. Vous voyez les projets dont vous êtes membre dans GitLab."}</p>
      )}

      {rows.length > 0 && <div className="table" role="table" aria-label="Projets" aria-rowcount={rows.length + 1}>
        <div role="rowgroup" className="head-group">
          <div role="row" className="row head">
            {sortHeader("name", "Projet")}
            <div role="columnheader">Environnement</div>
            {sortHeader("score", "Score")}
            <div role="columnheader">Pratiques</div>
            <div role="columnheader">CVE urgentes</div>
            {sortHeader("last_run", "Dernière analyse")}
          </div>
        </div>
        <div role="rowgroup" ref={scroller} className="scroller">
          <div style={{ height: virtual.getTotalSize(), position: "relative" }}>
            {items.map((v) => {
              const p = rows[v.index];
              const envs = ENVS.filter(([k]) => p.topics.includes(k));
              return (
                <div role="row" key={p.id} className={`row band-${p.score == null ? "none" : p.score >= 75 ? "high" : p.score >= 50 ? "mid" : "low"}`} aria-rowindex={v.index + 2} ref={virtual.measureElement} data-index={v.index}
                  style={{ position: "absolute", top: 0, transform: `translateY(${v.start}px)`, width: "100%" }}>
                  <div role="cell" className="name">
                    <Link to={`/p/${p.instance}/${p.path}`}>{p.path.split("/").at(-1)}</Link>
                    <span className="muted small" title={p.path}>{instances.find((i) => i.slug === p.instance)?.name ?? p.instance} · {p.namespace_path}</span>
                  </div>
                  <div role="cell" className="envs">{envs.length ? envs.map(([k, label]) => <span key={k} className={`badge env-${k}`}>{label}</span>) : <span className="muted small">Non classé</span>}</div>
                  <div role="cell"><Score score={p.score} coverage={p.coverage} /></div>
                  <div role="cell"><PracticeCell p={p.practices} /></div>
                  <div role="cell" className="urgent">{!p.vulns ? <span className="muted small">Non mesurées</span> : p.immediate + p.overdue === 0 ? <span className="muted small">Aucune</span> : <>
                    {p.immediate > 0 && <span className="badge tone-fail">{p.immediate} en Immédiat</span>}
                    {p.overdue > 0 && <span className="badge tone-fail">{p.overdue} hors délai</span>}</>}</div>
                  <div role="cell">{p.last_success_at && <span className="num-cell">{when(p.last_success_at)}</span>}{p.last_error ? <><span className="badge tone-not_applicable" title="L'analyse n'a pas pu lire ses sources ; le score affiché est celui de la dernière analyse réussie.">En échec</span>
                    <span className="small muted cell-note" title={p.last_error}>{p.last_error}</span></> : p.last_status === "running" || p.last_status === "queued" ? <span className="badge tone-running">En cours</span> : p.score == null ? <span className="muted small">Jamais analysé</span> : <Freshness at={p.last_success_at} />}</div>
                </div>
              );
            })}
          </div>
        </div>
      </div>}
      <p className="page-status" role="status">{projects.isFetchingNextPage ? "Chargement de la suite…" : ""}</p>
    </section>
  );

  if (instance && instances.length && !inst) return <NotFound why={`Aucun workspace « ${instance} » dans votre périmètre.`} />;
  if (namespace && groupsRead && !reading && !groups.some((g) => g.instance === instance && `${g.path}/`.startsWith(`${namespace}/`)))
    return <NotFound why={`Aucun groupe « ${namespace} » dans votre périmètre.`} />;
  return (
    <div className="with-nav">
    <GroupNav instance={instance} namespace={namespace} />
    <section aria-labelledby="portfolio-title" className="dash-main">
      <div className="hero banner">
        <div>
          {instance && <ScopeCrumbs instance={namespace ? instance : undefined} namespace={namespace?.split("/").slice(0, -1).join("/") || undefined} instances={instances} />}
          <div className="title-row">
            <h1 id="portfolio-title" tabIndex={-1}>{title}</h1>
            {!welcome && <button type="button" className="btn-soft" onClick={() => { setWelcome(true); requestAnimationFrame(() => document.getElementById("welcome-title")?.focus()); }}>Par où commencer ?</button>}
            {gitlabUrl && !DEMO && <a className="gitlab-link" href={gitlabUrl} target="_blank" rel="noreferrer">Ouvrir dans GitLab ↗<span className="sr-only"> (nouvel onglet)</span></a>}
          </div>
          <p className="hero-sub">{instance
            ? <>{namespace ? `Groupe ${namespace} et ses sous-groupes` : `Tous les groupes du workspace ${inst?.name ?? instance}`}.</>
            : <>Tous vos projets GitLab, notés sur les pratiques DevSecOps (référentiel OWASP DSOMM) : 100 veut dire que le projet atteint son niveau cible <Help term="score" label="le score" />.</>}</p>
        </div>
        <ExportBar instance={instance} namespace={namespace} env={env} />
      </div>
      {welcome && <Welcome s={s} analyse={tabUrl("analyse")} onClose={() => { setWelcome(false); document.getElementById("portfolio-title")?.focus(); }} />}
      <div className="tab-bar">
        <div role="tablist" aria-label="Vues du tableau de bord" className="tabs">
          {TABS.map(([key, label], i) => (
            <button key={key} role="tab" id={`tab-${key}`} aria-selected={tab === key} aria-controls={`panel-${key}`} tabIndex={tab === key ? 0 : -1}
              onClick={() => set("onglet", key === TABS[0][0] ? null : key)}
              onKeyDown={(e) => {
                const next = { ArrowRight: (i + 1) % TABS.length, ArrowLeft: (i + TABS.length - 1) % TABS.length, Home: 0, End: TABS.length - 1 }[e.key];
                if (next === undefined) return;
                e.preventDefault();
                set("onglet", next ? TABS[next][0] : null);
                document.getElementById(`tab-${TABS[next][0]}`)?.focus();
              }}>
              {label}
            </button>
          ))}
        </div>
        <EnvFilter counts={s?.envs} />
      </div>
      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
        {summary.isError && tab !== "inventaire" && <QueryError q={summary} />}
        {tab === "mesure" ? mesure : tab === "analyse" ? analyse : inventaire}
      </div>
    </section>
    </div>
  );
}

/** Every practice to complete in the scope, the foundation first, with its DSOMM family; one family or level at a time on demand. */
const SHORT = 15;
export function Gaps({ gaps: every }: { gaps: Summary["gaps"] }) {
  const [family, setFamily] = useState<string | null>(null);
  const [level, setLevel] = useState<number | null>(null);
  const [copied, setCopied] = useState("");
  const [all, setAll] = useState(false);
  const gaps = level ? every.filter((g) => g.level === level) : every;
  const count = (d: string) => gaps.filter((g) => g.dimension === d).length;
  const shown = family ? gaps.filter((g) => g.dimension === family) : gaps;
  // The foundation first: a practice of level 1 is where a scope starts, however widespread a level 3 one is.
  const { sort, toggle } = useSort<"name" | "level" | "absent" | "partial" | "missing">({ key: "level", dir: "asc" });
  const rows = [...shown].sort(compareBy(sort, (g, k) => (k === "name" ? practice(g.activity) : k === "absent" ? g.missing - g.partial : g[k]), (a, b) => b.missing - a.missing));
  // The scope's plan as a GitLab checklist: pasted into a group issue, the lead hands it out there.
  const copy = async () => {
    const md = rows.map((g) => `- [ ] ${practice(g.activity)} (niveau ${g.level}) : ${g.missing} projet${g.missing > 1 ? "s" : ""} sur ${g.measured}`).join("\n");
    try { await copyText(md); setCopied("Liste copiée : collez-la dans une issue du groupe."); }
    catch { setCopied("Copie refusée par le navigateur."); }
  };
  return (
    <section className="card gaps" aria-labelledby="gaps-title">
      <h2 id="gaps-title">Pratiques à compléter <span className="muted small">{gaps.length}</span></h2>
      <p className="card-sub">Les pratiques qui manquent dans ce périmètre, celles de niveau 1 d'abord, puis les plus répandues. À compléter : les projets mesurés où elle est absente ou partielle, jusqu'à leur niveau cible.</p>
      <div className="todo-tools">
        <div className="fam-filter" role="group" aria-label="Niveau DSOMM">
          <button type="button" aria-pressed={!level} onClick={() => setLevel(null)}>Tous niveaux <span className="sf-count">{every.length}</span></button>
          {[...new Set(every.map((g) => g.level))].sort().map((l) => (
            <button key={l} type="button" aria-pressed={level === l} onClick={() => setLevel(level === l ? null : l)}>Niveau {l} <span className="sf-count">{every.filter((g) => g.level === l).length}</span></button>
          ))}
        </div>
        {shown.length > 0 && <button type="button" className="secondary" onClick={copy}>Copier en liste de tâches</button>}
        <span className="muted small" role="status">{copied}</span>
      </div>
      {gaps.length === 0 ? <p className="muted">Aucune pratique manquante.</p> : (
        <>
          <div className="fam-filter" role="group" aria-label="Famille DSOMM">
            <button type="button" aria-pressed={!family} onClick={() => setFamily(null)}>Toutes <span className="sf-count">{gaps.length}</span></button>
            {FAMILIES.filter(count).map((d) => (
              <button key={d} type="button" aria-pressed={family === d} onClick={() => setFamily(family === d ? null : d)}>
                <FamilyIcon dim={d} size={22} />{dimension(d)} <span className="sf-count">{count(d)}</span>
              </button>
            ))}
          </div>
          <div className="table-scroll">
            <table className="t-fixed t-gaps" aria-label="Pratiques à compléter">
              <thead><tr>
                <SortTh k="name" label="Pratique" sort={sort} onSort={toggle} />
                <SortTh k="level" label="Niveau" sort={sort} onSort={toggle} className="num" />
                <SortTh k="absent" label="Absente" sort={sort} onSort={toggle} className="num" />
                <SortTh k="partial" label="Partielle" sort={sort} onSort={toggle} className="num" />
                <SortTh k="missing" label="À compléter" sort={sort} onSort={toggle} />
              </tr></thead>
              <tbody>
                {(all ? rows : rows.slice(0, SHORT)).map((g) => {
                  const pct = Math.round((100 * g.missing) / Math.max(1, g.measured));
                  return (
                    <tr key={g.activity} className={`fam-${familySlot(g.dimension)}`}>
                      <td><span className="gap-what"><FamilyIcon dim={g.dimension} size={28} /><span><span className="gap-name" title={g.activity}>{practice(g.activity)}</span><span className="muted small">{dimension(g.dimension)}</span></span></span></td>
                      <td className="num">{g.level}</td>
                      <td className="num"><strong>{g.missing - g.partial}</strong></td>
                      <td className="num">{g.partial}</td>
                      <td><span className="gap-meter"><span className="gap-bar" aria-hidden="true"><span style={{ width: `${pct}%` }} /></span><span>{g.missing} <span className="muted small">sur {g.measured}</span></span></span></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {!all && rows.length > SHORT && <button type="button" className="link" onClick={() => setAll(true)}>Voir les {rows.length} pratiques</button>}
        </>
      )}
    </section>
  );
}

/** The projects furthest from their target level: where a lead looks first. */
function Watch({ s, instances }: { s: Summary; instances: Instance[] }) {
  if (!s.lowest.length) return null;
  return (
    <section className="card watch" aria-labelledby="watch-title">
      <h2 id="watch-title">À surveiller</h2>
      <p className="card-sub">Les projets les plus loin de leur niveau cible</p>
      <div className="watch-list">
      {s.lowest.map((p) => (
        <Link key={`${p.instance}/${p.path}`} to={`/p/${p.instance}/${p.path}`} className={`pastel band-${p.score >= 75 ? "high" : p.score >= 50 ? "mid" : "low"}`}>
          <span className="pastel-title">{p.path.split("/").at(-1)}</span>
          <span className="pastel-path">{instances.find((i) => i.slug === p.instance)?.name ?? p.instance} · {p.path}</span>
          <Score score={p.score} coverage={p.coverage} />
        </Link>
      ))}
      </div>
    </section>
  );
}

// The lever that closes a practice on many projects at once, from where its evidence is read.
const LEVERS: [string, string, string[], string][] = [
  ["ci", "Un template CI partagé", ["CI fusionnée", "Artefacts", "API pipelines", "API jobs", "Rapport vuln."],
    "Un projet de templates dans le groupe, inclus par chaque .gitlab-ci.yml : une seule merge request par projet, et les évolutions suivent d'elles-mêmes."],
  ["group", "Les réglages hérités du groupe", ["API branches", "API approvals", "API MR", "API projet", "API variables", "API tokens", "API membres", "API commits"],
    "Branches protégées, approbations et règles de merge request se règlent une fois dans le groupe (Paramètres › Dépôt et Merge requests) et s'appliquent à tous ses projets."],
  ["files", "Des fichiers types à copier", ["Dépôt", "Dépôt du groupe"],
    "SECURITY.md, CODEOWNERS, fichiers de verrouillage : un modèle dans le groupe, copié par une merge request dans chaque projet."],
  ["tools", "Le raccordement aux outils de la plateforme", ["SonarQube", "Dependency-Track", "Registre des vuln.", "API MR + SonarQube"],
    "Projet déclaré dans SonarQube, SBOM envoyé à Dependency-Track : une fois raccordé, la preuve remonte seule."],
];
const SHARED_CI = "include:\n  - project: <groupe>/ci-templates\n    ref: main\n    file: securite.gitlab-ci.yml\n";

/** Practices grouped by the shared fix that closes them across projects: what a migration lead hands out first. */
function Levers({ gaps }: { gaps: Summary["gaps"] }) {
  const checks = useQuery({ queryKey: ["checks"], queryFn: () => api<Check[]>("/checks"), staleTime: Infinity }).data;
  if (!checks || !gaps.length) return null;
  const source = Object.fromEntries(checks.map((c) => [c.activity, c.source]));
  const groups = LEVERS.map(([key, label, sources, how]) => ({ key, label, how, gaps: gaps.filter((g) => sources.includes(source[g.activity])) })).filter((l) => l.gaps.length);
  return (
    <section className="card levers" aria-labelledby="levers-title">
      <h2 id="levers-title">Correctifs mutualisés</h2>
      <p className="card-sub">Les pratiques absentes regroupées par le correctif qui les règle sur tous les projets à la fois. Le nombre de projets est celui de la pratique la plus répandue du groupe.</p>
      <ul className="lever-list">
        {groups.map((l) => (
          <li key={l.key}>
            <details>
              <summary><strong>{l.label}</strong> <span className="muted small">règle {l.gaps.length} pratique{l.gaps.length > 1 ? "s" : ""}, jusqu'à {Math.max(...l.gaps.map((g) => g.missing))} projets concernés</span></summary>
              <p className="small">{l.how}</p>
              {l.key === "ci" && <pre className="snippet"><code>{SHARED_CI}</code></pre>}
              <ul className="plain small">{l.gaps.map((g) => <li key={g.activity}>{practice(g.activity)} <span className="muted">· N{g.level} · {g.missing} projet{g.missing > 1 ? "s" : ""} sans</span></li>)}</ul>
            </details>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Where the projects stand: one stacked bar with every band named and counted, never colour alone. */
function Distribution({ s }: { s: Summary }) {
  const bands = [
    { key: "high", label: "75 et plus", n: s.high },
    { key: "mid", label: "50 à 74", n: s.mid },
    { key: "low", label: "Moins de 50", n: s.low },
    // Never analysed or last analysis failed: with the three bands, every project of the scope is counted once.
    { key: "none", label: "Non mesurés", n: s.unmeasured },
  ];
  return (
    <figure className="card distribution">
      <figcaption>Répartition des scores</figcaption>
      <div className="stack" role="img" aria-label={bands.map((b) => `${b.label} : ${b.n}`).join(", ")}>
        {bands.filter((b) => b.n > 0).map((b) => <span key={b.key} className={`seg seg-${b.key}`} style={{ flexGrow: b.n }} title={`${b.label} : ${b.n}`} />)}
      </div>
      <ul className="bands">
        {bands.map((b) => (
          <li key={b.key}><span className={`swatch seg-${b.key}`} aria-hidden="true" /><span>{b.label}</span><strong>{b.n}</strong>
            <span className="muted small">{s.total ? Math.round((100 * b.n) / s.total) : 0} %</span></li>
        ))}
      </ul>
    </figure>
  );
}
