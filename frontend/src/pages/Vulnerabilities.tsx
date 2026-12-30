// Open vulnerabilities of the scope: the updates to make first (« À corriger »), how it goes and who is on it (« Suivi »), then every finding
// by CVE, by project or by delivered version, and where a component is used.
import { keepPreviousData, useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Fragment, useEffect, useRef } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, DtWork, Feed, meQuery, ProjectRow, Sla, Source, Summary, tenantLabel, VulnByProject, VulnCoverage, VulnItem, VulnProject } from "../api";
import { DtNotice, Exceptions, Versions } from "../components/Dtrack";
import { useUrlSearch } from "../components/TableTools";
import ComponentSearch from "../components/ComponentSearch";
import { ScopeCrumbs, useScopeData } from "../components/GroupNav";
import { EnvFilter, scopeQuery } from "../components/Pilot";
import { QueryError, Score, Skeleton } from "../components/status";
import { TrackingView } from "../components/Tracking";
import { FixLine, UpdatesView } from "../components/Updates";
import { Age, CveLink, Due, Exploitation, New, NOT_MEASURED, Response, RESPONSES, Severity, SevTag, Since, span, total, urgent, VulnBar } from "../components/Vulns";
import Select from "../components/Select";
import { Help } from "../components/Help";

const SCANNER: Record<string, string> = {
  dependency_scanning: "Dépendances", container_scanning: "Image de conteneur", sast: "Code (SAST)", dast: "Application (DAST)",
  secret_detection: "Secrets", api_fuzzing: "Fuzzing d'API", coverage_fuzzing: "Fuzzing", cluster_image_scanning: "Cluster",
  dependency_track: "Dependency-Track",
};
const LEVELS: [Severity | "", string][] = [["", "Toutes les sévérités"], ["critical", "Critiques"], ["high", "Hautes"], ["medium", "Moyennes"], ["low", "Basses"]];

const LIST_FILTERS = ["cve", "q", "severite", "reponse", "retard", "kev", "conteste", "couverture"];

const COVERAGE: [VulnCoverage, string, string][] = [
  ["reporting", "Remontent des vulnérabilités", "Dependency-Track ou le rapport de vulnérabilités de GitLab en signale."],
  ["clean", "SBOM publié, aucune vulnérabilité", "Le pipeline publie un SBOM CycloneDX et GitLab n'y trouve aucune CVE : un vrai zéro."],
  ["blind", "Sans SBOM CycloneDX", "Aucun SBOM dans les artefacts du pipeline : GitLab ne peut rien rapprocher des CVE, leur zéro ne prouve rien."],
  ["unmeasured", "Non mesurés", "Jamais analysés, artefacts illisibles ou GitLab sans licence Ultimate."],
];

// A developer opens the page for the commands, a head of security for the follow-up: the one of the two last opened comes first.
const HOME = "periskope-vulns-home";
const home = () => { try { return localStorage.getItem(HOME) === "suivi" ? "suivi" : "corriger"; } catch { return "corriger"; } };
const keep = (view?: string) => { if (view === "suivi" || view === "corriger") try { localStorage.setItem(HOME, view); } catch { /* storage blocked: « À corriger » */ } };

export default function Vulnerabilities() {
  const me = useQuery(meQuery);
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? undefined;
  const instance = get("instance"), namespace = get("namespace"), key = get("cve"), severity = get("severite") ?? "";
  const dt = useQuery({ queryKey: ["dt-work", scopeQuery(instance, namespace, get("env"))], queryFn: () => api<DtWork>(`/dt/work?${scopeQuery(instance, namespace, get("env"))}`), staleTime: 60_000 });
  // The page opens on the updates to make, or on the follow-up for who came for it the last time; a CVE or a filter of the list in the
  // address opens the list. Without Dependency-Track no version is known: the list again. « gains » is the former name of « À corriger »,
  // kept for the links already shared.
  const asked = get("vue") === "gains" ? "corriger" : get("vue") ?? (LIST_FILTERS.some(get) || (dt.data ? !dt.data.configured : dt.isError) ? "cve" : dt.data && home());
  const view = asked === "corriger" && dt.data?.configured === false ? "cve" : asked, byProject = view === "projets", byCve = view === "cve";
  useEffect(() => keep(view), [view]);
  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    // Typing a search or clearing the last filter stays on the view.
    if (view) next.set("vue", view);
    for (const [k, v] of Object.entries(changes)) if (v) next.set(k, v); else next.delete(k);
    // Views, filters and the chosen CVE are steps Back undoes; only the typed search replaces.
    setParams(next, { replace: "q" in changes });
  };
  const withCve = (k: string) => { const next = new URLSearchParams(params); next.set("cve", k); return `?${next}`; };
  const [search, setSearch] = useUrlSearch(get("q") ?? "", (q) => set({ q }));
  // Below 1400 px the projects come under the list: a choice brings them into view.
  const detail = useRef<HTMLElement>(null);
  const chosen = useRef(key);
  useEffect(() => {
    const r = detail.current?.getBoundingClientRect();
    if (r && (r.top > innerHeight || r.bottom < 0)) detail.current!.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    // Keyboard users follow their choice into the detail, and come back to its row when it closes.
    if (key && key !== chosen.current) document.getElementById("vuln-detail-title")?.focus({ preventScroll: true });
    else if (!key && chosen.current) document.querySelector<HTMLElement>(`.vuln-key[data-key="${CSS.escape(chosen.current)}"]`)?.focus();
    chosen.current = key;
  }, [key]);
  const scope = new URLSearchParams(scopeQuery(instance, namespace, get("env")));
  const listQs = new URLSearchParams(scope);
  if (get("q")) listQs.set("q", get("q")!);
  if (severity) listQs.set("severity", severity);
  const contested = get("conteste") === "1";
  if (contested) listQs.set("contested", "true");
  // What the dashboard counts, as filters: past their deadline, exploited, by response.
  const overdue = get("retard") === "1", kev = get("kev") === "1", response = get("reponse") ?? "";
  if (overdue) listQs.set("late", "true");
  if (kev) listQs.set("kev", "true");
  if (response) listQs.set("response", response);
  // By project, the API knows the scope and the search only: a filter left on from the list of CVEs would be refused.
  const byProjectQs = new URLSearchParams(scope);
  if (get("q")) byProjectQs.set("q", get("q")!);
  const list = useQuery({ queryKey: ["vulns", listQs.toString()], enabled: byCve, queryFn: () => api<{ measured: number; items: VulnItem[] }>(`/vulnerabilities?${listQs}`), placeholderData: keepPreviousData });
  const projects = useQuery({
    queryKey: ["vuln-projects", key, scope.toString()], enabled: !!key,
    queryFn: () => api<VulnProject[]>(`/vulnerabilities/projects?${new URLSearchParams({ ...Object.fromEntries(scope), key: key! })}`),
  });
  const summary = useQuery({ queryKey: ["projects-summary", scope.toString()], queryFn: () => api<Summary>(`/projects/summary?${scope}`), staleTime: 30_000, placeholderData: keepPreviousData });
  const bucket = get("couverture") as VulnCoverage | undefined;
  const inBucket = useQuery({
    queryKey: ["projects", "coverage", bucket, scope.toString()], enabled: !!bucket,
    queryFn: () => api<{ items: ProjectRow[]; next_cursor: string | null }>(`/projects?${new URLSearchParams({ ...Object.fromEntries(scope), vuln_coverage: bucket!, limit: "50" })}`),
  });
  const { instances } = useScopeData();
  const name = (slug: string) => instances.find((i) => i.slug === slug)?.name ?? slug;
  // The synthesis sits above the list: the list waits for it, instead of being pushed down under the reader's eyes.
  const ready = !summary.isLoading;
  // A button that goes with what it cleared leaves the keyboard on the search, not at the top of the page.
  const refocus = () => document.querySelector<HTMLInputElement>(".filters input[type=search]")?.focus();
  const items = list.data?.items ?? [];
  const selected = list.data?.items.find((v) => v.key === key);

  // The same view of a wider scope: what narrowed the list stays behind.
  const widen = (inst?: string, ns?: string) => `/vulnerabilites?${new URLSearchParams(Object.entries({ vue: view || undefined, instance: inst, namespace: ns, env: get("env") }).filter(([, v]) => v) as [string, string][])}`;
  const tab = (key: string, label: string, id?: string) => (
    // « retard » filters both the list of CVEs and the follow-up, « qui » the follow-up alone: another view starts without them.
    <button type="button" id={id} aria-pressed={view === key} onClick={() => { setSearch(""); set({ vue: key, q: null, qui: null, retard: null, ...(key === "cve" ? {} : { cve: null }) }); }}>{label}</button>
  );
  return (
    <article className="vulns-page">
      <header className="page-head banner">
        {instance && <ScopeCrumbs instance={namespace ? instance : undefined} namespace={namespace?.split("/").slice(0, -1).join("/") || undefined} instances={instances} url={widen} root={tenantLabel(me.data)} />}
        <h1 tabIndex={-1}>Vulnérabilités</h1>
        <p className="muted">
          {namespace ? `Groupe ${namespace}` : instance ? name(instance) : tenantLabel(me.data)}
          {" "}· vulnérabilités ouvertes de la branche par défaut
        </p>
      </header>

      <div className="tab-bar">
      <div className="status-filter" role="group" aria-label="Regrouper par">
        {dt.data?.configured && tab("corriger", "À corriger")}
        {tab("suivi", "Suivi")}
        {tab("cve", "Par CVE")}
        {tab("projets", "Par projet", "vue-projets")}
        {dt.data?.configured && <>{tab("versions", "Versions")}{tab("composants", "Composants")}{tab("exceptions", "Exceptions")}</>}
      </div>
      <EnvFilter counts={summary.data?.envs} />
      </div>

      <DtNotice />
      {dt.isError && <QueryError q={dt} />}
      {!view && <Skeleton lines={8} label="Chargement des vulnérabilités…" />}
      {view === "suivi" && <TrackingView qs={scope.toString()} instance={instance} namespace={namespace} summary={summary.data} dt={dt.data} />}
      {view === "composants" && <ComponentSearch qs={scope} asked={get("q") ?? ""} find={search} setFind={setSearch} />}
      {view === "corriger" && <UpdatesView qs={scope} read={!!dt.data?.synced_at} find={search} setFind={setSearch} />}
      {/* The synthesis folds in one line each: the list is what the reader came for. */}
      {(byCve || byProject) && !ready && <Skeleton lines={14} label="Chargement des vulnérabilités…" />}
      {(byCve || byProject) && summary.isError && !summary.data && <QueryError q={summary} />}
      {(byCve || byProject) && summary.data && summary.data.total > 0 && <Coverage s={summary.data} bucket={bucket} onBucket={(b) => set({ couverture: b === bucket ? null : b })}
        projects={inBucket.data} loading={inBucket.isLoading} name={name} />}
      {(byCve || byProject) && summary.data?.vulns && (
        <details className="card fold vulns vulns-overview">
          <summary><h2>{total(summary.data.vulns).toLocaleString("fr-FR")} vulnérabilités ouvertes</h2><span className="muted small">{[urgent(summary.data.vulns), late(summary.data.vulns) && `${late(summary.data.vulns)} hors délai`].filter(Boolean).join(" · ")}</span></summary>
          <p className="card-sub">{dt.data?.configured ? "Dépendances et images d'après Dependency-Track, code, secrets et application (SAST, DAST) d'après GitLab, non corrigées ni écartées"
            : "CVE et autres failles détectées par les scanners de GitLab (dépendances, conteneurs, SAST, DAST), non corrigées ni écartées"}</p>
          <div className="vulns-body">
            <div>
              <VulnBar v={summary.data.vulns} />
              <Deadlines v={summary.data.vulns} feeds={summary.data.feeds} sources={summary.data.sources} />
            </div>
            <div>
              <h3 className="vulns-sub">Projets les plus exposés {!byProject && <button type="button" className="link small" onClick={() => { set({ vue: "projets", q: null, cve: null }); document.getElementById("vue-projets")?.focus(); }}>Voir tous les projets</button>}</h3>
              {summary.data.vulns.exposed.length === 0 ? <p className="muted">Aucune vulnérabilité critique ou haute.</p> : (
                <ul className="exposed">
                  {summary.data.vulns.exposed.map((e) => (
                    <li key={`${e.instance}/${e.path}`}>
                      {/* The group with the name: two projects of the same name in two groups read apart. */}
                      <Link to={`/p/${e.instance}/${e.path}?vue=vulnerabilites`}>{e.path.split("/").slice(-2).join("/")}</Link>
                      <span className="muted small" title={e.path}>{e.path.split("/").length > 2 && e.path}</span>
                      <span className="badge tone-fail">{urgent(e.vulns)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        </details>
      )}

      {view === "versions" && <Versions qs={scope} />}
      {view === "exceptions" && <Exceptions qs={scope} />}
      {(byCve || byProject) && ready && <form className="filters" role="search" onSubmit={(e) => e.preventDefault()}>
        <label className="search">
          <span>{byProject ? "Projet" : "CVE ou titre"}</span>
          <input type="search" autoComplete="off" spellCheck={false} placeholder={byProject ? "portail, api-gateway…" : "CVE-2021-44228, log4j…"} value={search} onChange={(e) => setSearch(e.target.value)} />
        </label>
        <Select label="Workspace" hideLabel value={instance ?? ""} onChange={(v) => set({ instance: v || null, namespace: null, cve: null })}
          options={[["", "Tous les workspaces"], ...instances.map((i) => [i.slug, i.name] as const)]} />
        {namespace && <button type="button" className="chip" onClick={() => set({ namespace: null, cve: null })} aria-label={`Retirer le filtre groupe ${namespace}`}>Groupe {namespace} ✕</button>}
        {!byProject && <Select label="Sévérité" hideLabel value={severity} onChange={(v) => set({ severite: v || null })} options={LEVELS} />}
        {!byProject && <Select label="Réponse" hideLabel value={response} onChange={(v) => set({ reponse: v || null })}
          options={[["", "Toutes les réponses"], ...RESPONSES.map(([k, label]) => [k, label] as const)]} />}
        {!byProject && <button type="button" className="chip" aria-pressed={overdue} onClick={() => set({ retard: overdue ? null : "1" })}>Hors délai{overdue ? " ✕" : ""}</button>}
        {!byProject && <button type="button" className="chip" aria-pressed={kev} onClick={() => set({ kev: kev ? null : "1" })}
          title="Au catalogue KEV de la CISA : exploitées dans la nature">Exploitées (KEV){kev ? " ✕" : ""}</button>}
        {!byProject && <button type="button" className="chip" aria-pressed={contested} onClick={() => set({ conteste: contested ? null : "1" })}
          title="Les sources (NVD, GitHub, OSV) s'écartent de 2 points ou plus sur le score CVSS">Scores contestés{contested ? " ✕" : ""}</button>}
      </form>}

      {byProject && ready && <ByProject qs={byProjectQs} sla={summary.data?.vulns?.sla_hours} name={name} searched={search} onClear={() => { setSearch(""); set({ q: null }); refocus(); }} />}
      {byCve && list.isError && <QueryError q={list} />}
      {byCve && ready && list.isLoading && <Skeleton lines={8} label="Chargement des vulnérabilités…" />}
      {byCve && ready && list.data && list.data.measured === 0 && <p className="empty">{summary.data?.total === 0 ? (get("env") ? "Aucun projet dans cet environnement." : "Aucun projet dans ce périmètre.") : NOT_MEASURED}</p>}
      {byCve && ready && list.data && list.data.measured > 0 && (
        // Nothing chosen: the list takes the whole width; a choice opens the projects beside it.
        <div className={key ? "vulns-split" : undefined}>
          <section className="card" aria-labelledby="vuln-list-title">
            <h2 id="vuln-list-title">{items.length}{items.length === 1000 ? "+" : ""} vulnérabilité{items.length > 1 ? "s" : ""}</h2>
            {/* A filter's effect, said to who does not see the list change. */}
            <span className="sr-only" role="status">{list.isFetching ? "" : `${items.length} vulnérabilité${items.length > 1 ? "s" : ""} dans la liste`}</span>
            <p className="card-sub">Une ligne par CVE ou faille, quel que soit le nombre de projets touchés. Réponse SSVC <Help term="ssvc" label="la réponse SSVC" />, KEV <Help term="kev" label="KEV" />, EPSS <Help term="epss" label="EPSS" />.</p>
            {items.length === 0 ? <p className="muted">{search || severity || contested || overdue || kev || response ? <>Aucune vulnérabilité ouverte ne correspond à ces filtres. <button type="button" className="link"
              onClick={() => { setSearch(""); set({ q: null, severite: null, conteste: null, retard: null, kev: null, reponse: null }); refocus(); }}>Effacer les filtres</button></> : "Aucune vulnérabilité ouverte dans ce périmètre."}</p> : (
              <table aria-labelledby="vuln-list-title" className={`vuln-table cve-list${key ? "" : " cve-list-wide"}`}>
                {/* Fixed widths: the table never grows past its card, whatever a description holds; the identifier takes the rest. */}
                <colgroup><col /><col className="w-sev" /><col className="w-prio" /><col className="w-due" />{!key && <><col className="w-age" /><col className="w-num" /></>}</colgroup>
                <thead><tr><th scope="col">Identifiant</th><th scope="col">Sévérité</th><th scope="col">Réponse et exploitation</th><th scope="col">Échéance</th>{!key && <><th scope="col">Ouverte depuis</th><th scope="col" className="num">Projets</th></>}</tr></thead>
                <tbody>
                  {items.map((v) => (
                    <tr key={v.key} aria-current={v.key === key ? "true" : undefined} className={v.key === key ? "selected" : undefined}>
                      <td>
                        {/* A link, not a button: a middle click opens the CVE in a tab of its own. */}
                        <Link to={withCve(v.key)} data-key={v.key} className={`vuln-key${v.cve ? " vuln-id" : ""}`}>{v.cve ? v.key : v.title}</Link>
                        {v.cve && <span className="muted small vuln-title" title={v.title}>{v.title}</span>}
                      </td>
                      <td><SevTag s={v.severity} /></td>
                      <td><Response r={v.response} /> <Exploitation kev={v.kev} epss={v.epss} /> <CertTags v={v} /></td>
                      <td>{v.deadline_at ? <Due at={Date.parse(v.deadline_at)} /> : <span className="muted small">sans délai</span>}
                        {v.overdue > 0 && v.overdue < v.projects && <span className="muted small vuln-title">en retard dans {v.overdue} projet{v.overdue > 1 ? "s" : ""} sur {v.projects}</span>}</td>
                      {/* Beside the chosen CVE's projects, the list keeps what is needed to pick the next one. */}
                      {!key && <><td><Since at={v.detected_at} /> <New at={v.detected_at} /></td>
                      <td className="num">{v.projects}</td></>}
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          {key && (
          <section ref={detail} className="card vuln-detail" aria-labelledby="vuln-detail-title">
              <>
                <div className="vuln-detail-head">
                  <h2 id="vuln-detail-title" tabIndex={-1}>{selected?.cve || !selected ? key : selected.title}</h2>
                  <button type="button" className="secondary" onClick={() => set({ cve: null })}>Fermer</button>
                </div>
                {/* Hidden from the list by a search, the chosen CVE keeps its severity: the worst of its projects, which come first. */}
                {(selected || projects.data?.[0]) && <p className="vuln-meta"><span className="muted small">Sévérité</span> <SevTag s={selected?.severity ?? projects.data![0].severity} />
                  {selected && <><span className="muted small">Réponse</span> <Response r={selected.response} /> <Exploitation kev={selected.kev} epss={selected.epss} /></>}{selected?.cve && <span>{selected.title}</span>}
                  <Link to={`/vulnerabilites/cve/${encodeURIComponent(key)}`}>Fiche de suivi</Link>
                  <CveLink k={key} /></p>}
                {dt.data?.configured && <FixLine cve={key} scope={scope} />}
                {projects.isLoading && <Skeleton lines={4} label="Chargement des projets…" />}
                {projects.isError && <QueryError q={projects} />}
                {projects.data?.length === 0 && <p className="muted">Plus ouverte dans aucun projet de ce périmètre : <Link to={`/vulnerabilites/cve/${encodeURIComponent(key)}`}>voir la fiche de suivi</Link>.</p>}
                {projects.data && projects.data.length > 0 && (
                  <>
                    <h3 className="vulns-sub">{projects.data.length} projet{projects.data.length > 1 ? "s" : ""} touché{projects.data.length > 1 ? "s" : ""}</h3>
                    <table aria-label="Projets touchés" className="vuln-table">
                      <thead><tr><th scope="col">Projet</th><th scope="col">Détectée par</th><th scope="col">Réponse et ancienneté</th><th scope="col">Score</th></tr></thead>
                      <tbody>
                        {projects.data.map((p) => (
                          <tr key={`${p.instance}/${p.path}`}>
                            <td><Link to={`/p/${p.instance}/${p.path}?vue=vulnerabilites`} title={p.path}>{p.path.split("/").at(-1)}</Link><span className="muted small vuln-title">{name(p.instance)} · {group(p.path)}</span></td>
                            <td>{SCANNER[p.type] ?? p.type}{p.trees && <span className="muted small vuln-title">{p.trees.join(", ")}{p.components?.length ? ` · ${p.components.join(", ")}` : ""}</span>}</td>
                            <td><Response r={p.response} /><span className="vuln-title"><Age since={p.detected_at} overdue={p.overdue} deadline={p.deadline_at} /></span></td>
                            <td><Score score={p.score} coverage={p.coverage} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </>
                )}
              </>
          </section>
          )}
        </div>
      )}

    </article>
  );
}

/** What the cyber cell adds to a CVE: a CERT-FR alert, sources that disagree on its score, a decision in force. */
function CertTags({ v }: { v: VulnItem }) {
  return <>
    {v.certfr && <span className="badge tone-fail" title="Alerte CERT-FR : exploitation active">CERT-FR</span>}
    {v.contested && <span className="badge tone-warn" title="Les sources s'écartent de 2 points ou plus sur le score CVSS : la cellule cyber tranche">Score contesté</span>}
    {v.decided && <span className="badge tone-info" title="Une décision de la cellule cyber s'applique à au moins un projet">Décision cyber</span>}
  </>;
}

/** A project's group path, breakable after each « / » so a narrow column wraps between segments, never inside a name. */
function group(path: string) {
  return path.split("/").slice(0, -1).map((seg, i) => <Fragment key={i}>{i > 0 && <>/<wbr /></>}{seg}</Fragment>);
}

/** Projects with open vulnerabilities, most urgent first (by SSVC response, then past deadline); more load while scrolling. */
function ByProject({ qs, sla, name, searched, onClear }: { qs: URLSearchParams; sla?: Sla; name: (slug: string) => string; searched: string; onClear: () => void }) {
  const pages = useInfiniteQuery({
    queryKey: ["vulns-by-project", qs.toString()],
    queryFn: ({ pageParam, signal }) => api<{ items: VulnByProject[]; next_offset: number | null }>(`/vulnerabilities/by-project?${new URLSearchParams({ ...Object.fromEntries(qs), offset: String(pageParam) })}`, { signal }),
    initialPageParam: 0,
    getNextPageParam: (last) => last.next_offset ?? undefined,
    placeholderData: keepPreviousData,
  });
  const rows = pages.data?.pages.flatMap((p) => p.items) ?? [];
  const end = useRef<HTMLDivElement>(null);
  const { hasNextPage, isFetchingNextPage, fetchNextPage } = pages;
  useEffect(() => {
    if (!end.current || !hasNextPage) return;
    const seen = new IntersectionObserver(([e]) => { if (e.isIntersecting && !isFetchingNextPage) fetchNextPage(); }, { rootMargin: "200px" });
    seen.observe(end.current);
    return () => seen.disconnect();
  }, [hasNextPage, isFetchingNextPage, fetchNextPage]);
  if (pages.isError) return <QueryError q={pages} />;
  if (pages.isLoading) return <Skeleton lines={8} label="Chargement des projets…" />;
  return (
    <section className="card" aria-labelledby="by-project-title">
      <h2 id="by-project-title">Projets touchés, les plus impactés d'abord</h2>
      <p className="card-sub">Nombre de vulnérabilités ouvertes par réponse SSVC <Help term="ssvc" label="la réponse SSVC" />, qui fixe le délai{sla ? ` : ${RESPONSES.filter(([k]) => sla[k]).map(([k, l]) => `${l.toLowerCase()} ${span(sla[k]!)}`).join(", ")}` : ""}.</p>
      {rows.length === 0 ? <p className="muted">{searched ? <>Aucun projet touché ne correspond à « {searched} ». <button type="button" className="link" onClick={onClear}>Effacer la recherche</button></> : "Aucun projet avec une vulnérabilité ouverte."}</p> : (
        <table aria-labelledby="by-project-title" className="vuln-table">
          <thead><tr><th scope="col">Projet</th>{RESPONSES.map(([k, l, why]) => <th key={k} scope="col" className="num" title={why}>{l}</th>)}
            <th scope="col" className="num">Hors délai</th><th scope="col" className="num">Exploitées (KEV)</th><th scope="col" className="num">Total</th><th scope="col">Score</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={`${r.instance}/${r.path}`}>
                <td><Link to={`/p/${r.instance}/${r.path}?vue=vulnerabilites`} title={r.path}>{r.path.split("/").at(-1)}</Link><span className="muted small vuln-title">{name(r.instance)} · {group(r.path)}</span></td>
                {RESPONSES.map(([k, , , tone]) => <td key={k} className="num">{r.by_response[k] ? (k === "immediate" ? <span className={`badge ${tone}`}>{r.by_response[k]}</span>
                  : <strong>{r.by_response[k]}</strong>) : <span className="muted">0</span>}</td>)}
                <td className="num">{r.overdue ? <span className="badge tone-fail">{r.overdue}</span> : 0}</td>
                <td className="num">{r.kev || 0}</td>
                <td className="num">{r.total}</td>
                <td><Score score={r.score} coverage={r.coverage} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <div ref={end} />
      {hasNextPage && <p><button type="button" className="link" disabled={isFetchingNextPage} onClick={() => fetchNextPage()}>{isFetchingNextPage ? "Chargement…" : "Afficher plus de projets"}</button></p>}
    </section>
  );
}

/** Can the vulnerability counts be trusted? Share of projects whose zero means something, and which ones are blind. */
function Coverage({ s, bucket, onBucket, projects, loading, name }: {
  s: Summary; bucket?: VulnCoverage; onBucket: (b: VulnCoverage) => void; loading: boolean;
  projects?: { items: ProjectRow[]; next_cursor: string | null }; name: (slug: string) => string;
}) {
  const c = s.vuln_coverage;
  const pct = s.total ? Math.round((100 * (c.reporting + c.clean)) / s.total) : 0;
  const label = COVERAGE.find(([k]) => k === bucket);
  // Every project covered: nothing to warn about.
  if (pct === 100 && !bucket) return null;
  return (
    // Folded: one line says how far the figures below can be trusted, and the list starts sooner. Open when one of its bands is the filter.
    <details className="card fold coverage" open={!!bucket || undefined}>
      <summary><h2 id="coverage-title">Couverture : {pct} % des projets</h2><span className="muted small">{c.reporting + c.clean} sur {s.total} ont des vulnérabilités connues, ou un SBOM qui prouve qu'ils n'en ont pas</span></summary>
      <p className="small">Pour les autres, un zéro ne prouve rien <Help term="couverture_vulns" label="cette couverture" />.</p>
      <div className="stack" role="img" aria-label={COVERAGE.map(([k, l]) => `${l} : ${c[k]}`).join(", ")}>
        {COVERAGE.filter(([k]) => c[k] > 0).map(([k, l]) => <span key={k} className={`seg seg-${k}`} style={{ flexGrow: c[k] }} title={`${l} : ${c[k]}`} />)}
      </div>
      <ul className="bands cov-bands">
        {COVERAGE.map(([k, l, help]) => (
          <li key={k}>
            <button type="button" aria-pressed={bucket === k} onClick={() => onBucket(k)} title={help}>
              <span className={`swatch seg-${k}`} aria-hidden="true" /><span>{l}</span><strong>{c[k]}</strong>
            </button>
          </li>
        ))}
      </ul>
      {label && (
        <div className="cov-list" aria-live="polite">
          <h3 className="vulns-sub">{label[1]}</h3>
          <p className="muted small">{label[2]}</p>
          {loading && <Skeleton lines={3} label="Chargement des projets…" />}
          {projects && (projects.items.length === 0 ? <p className="muted">Aucun projet.</p> : (
            <ul>
              {projects.items.map((p) => (
                <li key={p.id}>
                  <Link to={`/p/${p.instance}/${p.path}?vue=${bucket === "blind" ? "preuves" : "vulnerabilites"}`}>{p.path}</Link>
                  <span className="muted small">{name(p.instance)}</span>
                </li>
              ))}
              {projects.next_cursor && <li className="muted small">Les 50 premiers seulement : choisissez un workspace ou un groupe pour affiner.</li>}
            </ul>
          ))}
          {bucket === "blind" && <p className="small">Pour corriger : envoyer le SBOM de chaque version à Dependency-Track ou, avec GitLab Ultimate, publier un rapport CycloneDX dans les artefacts du pipeline (<code>artifacts:reports:cyclonedx</code>).</p>}
        </div>
      )}
    </details>
  );
}

const day = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString("fr-FR") : "");
/** How many open vulnerabilities are past the deadline of their response. */
const late = (v: NonNullable<Summary["vulns"]>) => RESPONSES.reduce((n, [k]) => n + (v.overdue[k] ?? 0), 0);
const STALE_MS = 2 * 86_400_000;

/** Correction deadlines by SSVC response, how many are past them, and how fresh every CVE source is. */
function Deadlines({ v, feeds, sources }: { v: NonNullable<Summary["vulns"]>; feeds: Summary["feeds"]; sources: Source[] }) {
  const feed = (name: string, f: Feed) => !f.configured ? `${name} non configuré`
    : f.fetched_at ? `${name} du ${day(f.published && !f.published.includes(".") ? f.published : f.fetched_at)} (${f.rows?.toLocaleString("fr-FR")} CVE)${f.error ? ", dernière lecture en échec" : ""}`
    : `${name} jamais lu${f.error ? ` : ${f.error}` : ""}`;
  const none = !feeds.kev.configured && !feeds.epss.configured && !sources.some((x) => x.via === "dependency-track");
  const mirrors = sources.filter((x) => x.via === "dependency-track");
  const stale = (x: Source) => !x.completed_at || Date.now() - Date.parse(x.completed_at) > STALE_MS;
  return (
    <div className="deadlines">
      {/* One line by response says what is late; the table and the sources behind it fold away, a stale source stays in sight. */}
      <h3 className="vulns-sub">Délais de correction par réponse SSVC <Help term="ssvc" label="la réponse SSVC" /> <span className="muted small">{late(v)} hors délai{v.kev ? ` · ${v.kev} exploitée${v.kev > 1 ? "s" : ""} (KEV)` : ""}</span></h3>
      <ul className="late-line">
        {RESPONSES.filter(([k]) => (v.by_response?.[k] ?? 0) > 0).map(([k]) => (
          <li key={k}><Response r={k} /> <strong>{v.by_response?.[k] ?? 0}</strong>{v.overdue[k] ? <span className="t-fail small"> dont {v.overdue[k]} hors délai</span> : null}</li>
        ))}
      </ul>
      {mirrors.some(stale) && <p className="small"><span className="badge tone-fail">Pas à jour depuis plus de 2 jours</span> {mirrors.filter(stale).map((x) => x.name).join(", ")} : les nouvelles CVE n'y remontent plus.</p>}
      <details className="deadlines-more">
        <summary>Délais, définitions et sources</summary>
      <table aria-label="Délais de correction par réponse SSVC" className="vuln-table">
        <thead><tr><th scope="col">Réponse</th><th scope="col">Délai</th><th scope="col" className="num">Ouvertes</th><th scope="col" className="num">Hors délai</th></tr></thead>
        <tbody>
          {RESPONSES.map(([k, , why]) => (
            <tr key={k}>
              <td><Response r={k} /><span className="muted small vuln-title">{why}</span></td>
              <td>{v.sla_hours[k] ? span(v.sla_hours[k]!) : "sans délai"}</td>
              <td className="num">{v.by_response?.[k] ?? 0}</td>
              <td className="num">{v.overdue[k] ? <span className="badge tone-fail">{v.overdue[k]}</span> : v.sla_hours[k] ? 0 : "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="muted small">{none ? "KEV et EPSS non configurés (miroir interne, valeurs vulnFeeds du chart) : l'exploitation n'est pas connue, la réponse suit la sévérité et l'environnement."
        : `Exploitation : ${feed("KEV", feeds.kev)} · ${feed("EPSS", feeds.epss)}${feeds.certfr?.configured ? ` · ${feed("CERT-FR", feeds.certfr)}` : ""}.`}</p>
      {mirrors.length > 0 && <p className="small sources">Sources de CVE de Dependency-Track : {mirrors.map((x, i) => (
        <span key={x.name}>{i > 0 && " · "}{x.name} {x.completed_at ? `du ${day(x.completed_at)}` : "jamais mise à jour"}
          {stale(x) && <span className="badge tone-fail">plus de 2 jours</span>}</span>))}</p>}
      </details>
      {v.dated === 0 && <p className="muted small">Dates de détection pas encore lues : elles arrivent avec la prochaine analyse de chaque projet.</p>}
    </div>
  );
}
