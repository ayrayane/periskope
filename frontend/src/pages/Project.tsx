// Project page, one tab per question: what to do now, where the practices stand (each with its evidences), what is exposed, what changed.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, type ReactNode, useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Activity, ActivityStatus, api, ApiError, Branch, BranchScore, copyText, DEMO, Check, CheckResult, Diff, DtQuickWin, Project as P, projectUrl, RoadmapItem, Run, Summary, VulnItem } from "../api";
import BranchPicker from "../components/BranchPicker";
import ScoreChart from "../components/ScoreChart";
import FixGuide from "../components/FixGuide";
import FixIt, { FixItNote, useFixable } from "../components/FixIt";
import GroupNav, { ScopeCrumbs, useScopeData } from "../components/GroupNav";
import { Help } from "../components/Help";
import { compareBy, SortTh, StatusFilter, useSort } from "../components/TableTools";
import { ActivityBadge, ago, CheckMark, NotFound, PracticeCounts, QueryError, RUN_LABEL, Score, Skeleton, TRIGGER, when } from "../components/status";
import { ProjectBricks } from "../components/Dtrack";
import { UpdatesTable, useUpdates } from "../components/Updates";
import { Due, Exploitation, New, NOT_MEASURED, Response, SevTag, Since, total, VulnBar } from "../components/Vulns";
import { ScopeEditor } from "./Scope";
import { dimension as dimLabel, practice, why } from "../labels";
import Radar from "../components/Radar";

const TABS = [
  ["a-faire", "À faire"],
  ["activites", "Pratiques"],
  ["vulnerabilites", "Vulnérabilités"],
  ["historique", "Historique"],
  ["cadrage", "Cadrage"],
] as const;
type Tab = (typeof TABS)[number][0];
// Views merged into another: their links, shared or bookmarked, open the tab that holds them now.
const MOVED: Record<string, Tab> = { preuves: "activites", branches: "historique" };
// Where an evidence is read, in the reader's words: which GitLab API it was does not help fix it.
const source = (x: string) => (x === "API MR + SonarQube" ? "GitLab et SonarQube" : x.startsWith("API ") ? "GitLab" : x);
const ACTIVE = ["queued", "running"];
// Evidences of a practice, in reading order.
const RESULT: (CheckResult["status"] | undefined)[] = ["fail", "unknown", undefined, "pass", "not_applicable"];
// Most urgent first when sorting by state.
const SEVERITY: ActivityStatus[] = ["not_implemented", "partial", "unknown", "implemented", "not_applicable", "out_of_scope"];
type ActFilter = "all" | "todo" | "unknown" | "done";
const ACT_FILTER: Record<ActFilter, ActivityStatus[]> = {
  all: SEVERITY, todo: ["not_implemented", "partial"], unknown: ["unknown"], done: ["implemented"],
};

export default function Project() {
  const { instance = "", "*": path = "" } = useParams();
  const url = projectUrl(instance, path);
  const client = useQueryClient();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [branch, setBranch] = useState<string | null>(null);
  const [branchInvalid, setBranchInvalid] = useState(false);
  // The page stays mounted from one project to the next: a branch picked on the previous one is not this one's.
  useEffect(() => { setBranch(null); setBranchInvalid(false); }, [url]);

  const project = useQuery({ queryKey: ["project", url], queryFn: () => api<P>(url) });
  const scope = useScopeData();
  // The updates that remove this project's CVEs: the first thing to do, before any practice.
  const wins = useUpdates(new URLSearchParams({ instance, project: path }), !!(project.data?.dt ?? project.data?.vulns));
  // This project's decisions, not only the organisation's: an evidence set aside here shows as such (the scope page refreshes it).
  const checks = useQuery({ queryKey: ["checks", url], queryFn: () => api<Check[]>(`/checks?${new URLSearchParams({ instance, project: path })}`) });
  const activities = useQuery({ queryKey: ["activities"], queryFn: () => api<{ items: Activity[] }>("/activities"), staleTime: Infinity });
  // The run followed stays once it ends (the project then has no active run): its badge says how it ended until the page changes project.
  const [followed, setFollowed] = useState<{ url: string; id: number } | null>(null);
  const live = project.data?.active_run;
  useEffect(() => { if (live) setFollowed({ url, id: live }); }, [live, url]);
  const activeId = live ?? (followed?.url === url ? followed.id : undefined);
  // Live state by polling: every 3 s, every 10 s once the run is two minutes old (wherever it was launched from).
  const active = useQuery({
    queryKey: ["run", activeId],
    queryFn: () => api<Run>(`/runs/${activeId}`),
    enabled: !!activeId,
    refetchInterval: (q) => {
      const run = q.state.data;
      if (run && !ACTIVE.includes(run.status)) return false;
      return run && Date.now() - Date.parse(run.created_at) > 120_000 ? 10_000 : 3_000;
    },
  });
  const activeStatus = active.data?.status;
  useEffect(() => {
    if (activeStatus && !ACTIVE.includes(activeStatus)) client.invalidateQueries({ queryKey: ["project", url] });
  }, [activeStatus, client, url]);
  const launch = useMutation({
    mutationFn: (b: string | null) =>
      api<{ id: number }>(`${url}/runs`, { method: "POST", body: JSON.stringify(b ? { branch: b } : {}), headers: { "Idempotency-Key": crypto.randomUUID() } }),
    onSuccess: (r, b) => {
      // A branch analysis is checked on its own page, next to the comparison with the reference.
      if (b) navigate(`/r/${r.id}`);
    },
    onSettled: () => { client.invalidateQueries({ queryKey: ["project", url] }); client.invalidateQueries({ queryKey: ["branch-scores", url] }); },
  });

  if (project.isError) {
    const e = project.error as ApiError;
    return e.status === 404 ? <NotFound why="Ce projet n'existe pas ou n'est pas dans votre périmètre." /> : <QueryError q={project} />;
  }
  // The side menu is there while the project loads: the page does not slide right when it arrives.
  if (!project.data) return <div className="with-nav"><GroupNav /><div className="dash-main"><Skeleton lines={6} label="Chargement du projet…" /></div></div>;
  const p = project.data;
  const gitlab = scope.instances.find((i) => i.slug === p.instance);
  // The score in words: what is counted up to the target level, what is in place, what could not be checked.
  const counted = (activities.data?.items ?? []).filter((a) => a.level <= p.target_level && !["not_applicable", "out_of_scope"].includes(p.statuses?.[a.name]?.status ?? "unknown"));
  const n = (st: ActivityStatus) => counted.filter((a) => (p.statuses?.[a.name]?.status ?? "unknown") === st).length;
  const counts = p.last_run && counted.length
    ? { counted: counted.length, done: n("implemented"), partial: n("partial"), missing: n("not_implemented"), unknown: n("unknown") } : null;
  // Never analysed: only the tabs that can hold something, not five times « not analysed ». Dependency-Track may know its CVEs already.
  const tabs = TABS.filter(([key]) => (key !== "cadrage" || p.can_launch) && (p.last_run || !["activites", "a-faire"].includes(key)) && (key !== "vulnerabilites" || p.last_run || p.vulns || p.dt));
  const vue = params.get("vue") ?? "", asked = MOVED[vue] ?? vue;
  const tab: Tab = tabs.find(([k]) => k === asked)?.[0] ?? tabs[0][0];
  // From a figure or a link above the tabs: the list it opens is brought on screen, not changed out of sight.
  const openTab = (key: Tab) => { selectTab(key); requestAnimationFrame(() => { const t = document.getElementById(`tab-${key}`); t?.focus({ preventScroll: true }); t?.scrollIntoView({ block: "start" }); }); };
  const selectTab = (key: Tab) => setParams((prev) => { const n = new URLSearchParams(prev); n.set("vue", key); return n; });
  const results = p.last_run?.results ?? {};
  const running = !!activeStatus && ACTIVE.includes(activeStatus);
  const onBranch = branch && branch !== p.default_branch ? branch : null;

  return (
    <div className="with-nav">
    <GroupNav instance={p.instance} namespace={p.namespace_path} />
    <article aria-labelledby="project-title" className="dash-main">
      <header className="project-head banner">
        <div>
          <ScopeCrumbs instance={p.instance} namespace={p.namespace_path} instances={scope.instances} />
          <div className="title-row">
            <h1 id="project-title" tabIndex={-1}>{p.path.split("/").at(-1)}</h1>
            {gitlab && !DEMO && <a className="gitlab-link" href={`${gitlab.url.replace(/\/$/, "")}/${p.path}`} target="_blank" rel="noreferrer">Ouvrir dans GitLab ↗<span className="sr-only"> (nouvel onglet)</span></a>}
          </div>
          <p className="muted">
            <span className="mono">{p.path}</span>{gitlab && <> sur {gitlab.name}</>} · branche de référence <code>{p.default_branch}</code> · niveau cible {p.target_level}
            {p.last_run && <> · analysé <time dateTime={p.last_run.finished_at ?? undefined} title={when(p.last_run.finished_at)}>{p.last_run.finished_at ? ago(p.last_run.finished_at) : "—"}</time> sur {gitlab && !DEMO ? <a href={`${gitlab.url.replace(/\/$/, "")}/${p.path}/-/commit/${p.last_run.commit_sha}`} target="_blank" rel="noreferrer"><code>{p.last_run.commit_sha.slice(0, 8)}</code><span className="sr-only"> (commit dans GitLab, nouvel onglet)</span></a> : <code>{p.last_run.commit_sha.slice(0, 8)}</code>}</>}
          </p>
          {p.last_run && <Changes run={p.last_run.id} />}
          <div className="run-bar">
            {p.can_launch && (
              <>
                <BranchPicker key={url} url={url} value={p.default_branch ?? ""} onChange={(b, invalid) => { setBranch(b); setBranchInvalid(invalid); }} />
                <button type="button" className="secondary" disabled={launch.isPending || branchInvalid || (running && !onBranch)}
                  onClick={() => launch.mutate(onBranch)}>
                  {running && !onBranch ? "Analyse en cours…" : onBranch ? "Analyser la branche" : "Lancer une analyse"}
                </button>
              </>
            )}
            <span role="status">
              {active.data && <span className={`badge ${running ? "tone-running" : activeStatus === "failed" ? "tone-fail" : "tone-pass"}`}>{RUN_LABEL[active.data.status]}</span>}
            </span>
            {launch.error && <span className="error" role="alert">{(launch.error as Error).message}</span>}
          </div>
        </div>
        <div className="head-score">
          <Score score={p.score} coverage={p.coverage} size="lg" />
          {counts ? <PracticeCounts p={counts} onMissing={() => openTab("a-faire")} />
            : p.last_run && activities.isLoading && <Skeleton lines={3} label="Chargement des pratiques…" />}
          {p.score != null && <span className="muted small">Comment lire ces chiffres <Help term="chiffres" label="le score et la couverture" /></span>}
        </div>
      </header>

      {p.last_error && <p className="notice">Dernière analyse impossible : {p.last_error}. Le score affiché reste celui de la dernière analyse réussie.</p>}

      {!p.last_run && <p className="empty">Pas encore analysé : il le sera à la prochaine revue nocturne{p.can_launch ? ", ou dès maintenant avec « Lancer une analyse »" : ". Un mainteneur du projet peut aussi la lancer d'ici"}.</p>}

      <div role="tablist" aria-label="Vues du projet" className="tabs">
        {tabs.map(([key, label], i) => (
          <button key={key} role="tab" id={`tab-${key}`} aria-selected={tab === key} aria-controls={`panel-${key}`} tabIndex={tab === key ? 0 : -1}
            onClick={() => selectTab(key)}
            onKeyDown={(e) => {
              const next = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key];
              if (next === undefined) return;
              e.preventDefault();
              selectTab(tabs[next][0]);
              document.getElementById(`tab-${tabs[next][0]}`)?.focus();
            }}>
            {label}
          </button>
        ))}
      </div>
      <section role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} tabIndex={0}>
        {tab === "cadrage" ? (
          <ScopeEditor key={`${p.instance}/${p.path}`} where={{ instance: p.instance, project: p.path }} canEdit={p.can_launch} />
        ) : tab === "activites" ? (
          <>
          <p className="panel-intro">Les pratiques attendues et leur état <Help term="statuts" label="les statuts" />. Ouvrez-en une pour voir pourquoi elle compte et ses preuves <Help term="preuve" label="une preuve" />.
            Un résultat faux pour ce projet ? Un mainteneur l'écarte, avec son motif, dans l'onglet Cadrage.</p>
          {activities.isError && <QueryError q={activities} />}
          {checks.isError && <QueryError q={checks} />}
          {/* Mounted once the catalogue is in: its filter opens on what is left to do, which it cannot tell from an empty list. */}
          {(activities.isLoading || checks.isLoading) && <Skeleton lines={8} label="Chargement des pratiques…" />}
          {activities.data && !checks.isLoading && <Activities key={url} project={p} url={url} checks={checks.data ?? []} results={results} activities={activities.data.items} expanded={vue === "preuves"} />}
          </>
        ) : tab === "vulnerabilites" ? (
          <>
          <section className="card vulns vulns-project" aria-labelledby="vulns-title">
            <h2 id="vulns-title">Vulnérabilités ouvertes {p.vulns && <span className="muted">{total(p.vulns)}</span>}</h2>
            {wins.isError && <QueryError q={wins} />}
            {!!wins.data?.length && <div className="project-wins"><h3 className="vulns-sub">Mises à jour qui corrigent</h3><UpdatesTable list={wins.data} alone label="Mises à jour qui corrigent" /></div>}
            {p.vulns ? <VulnBar v={p.vulns} /> : <p className="muted">{NOT_MEASURED}</p>}
            {p.vulns && total(p.vulns) > 0 && <ProjectVulns project={p} count={total(p.vulns)} wins={wins.data ?? []} />}
            {p.dt && <p className="muted small">Dépendances et images d'après Dependency-Track ; code, secrets et application d'après GitLab. <Link to={`/vulnerabilites?vue=projets&q=${encodeURIComponent(p.path)}`}>Voir ce projet dans la page Vulnérabilités</Link></p>}
            {!p.dt && results["gitlab.sbom_artifact"]?.status === "fail" && <p className="notice">Aucun SBOM CycloneDX publié par le pipeline : GitLab ne peut pas rapprocher les dépendances des CVE, un zéro ici ne prouve rien.</p>}
            {p.vulns && gitlab?.enterprise && !DEMO && <a href={`${gitlab.url.replace(/\/$/, "")}/${p.path}/-/security/vulnerability_report`} target="_blank" rel="noreferrer">Voir le détail dans GitLab ↗<span className="sr-only"> (nouvel onglet)</span></a>}
            {p.vulns && total(p.vulns) > 0 && <p className="small false-positive"><strong>Faux positif ou risque accepté ?</strong>{" "}
              {p.dt ? <>Déclarez-le dans le fichier VEX du dépôt <Help term="vex" label="VEX" /> (justification, ou exception avec échéance) : Dependency-Track le relit et la CVE sort des comptes.</>
                : <>Dans le rapport de vulnérabilités de GitLab, ouvrez la vulnérabilité et passez-la à « Rejetée » avec sa raison (faux positif, risque accepté…) : elle sort des comptes à la synchronisation suivante.</>}</p>}
          </section>
          {!!p.closed?.length && (
            <section className="card closed" aria-labelledby="closed-title">
              <h2 id="closed-title">Corrigées depuis 30 jours <span className="muted">{p.closed.length}</span></h2>
              <p className="card-sub">Elles ne sont plus dans aucune version en service.</p>
              <ul className="closed-list">{p.closed.map((x) => (
                <li key={x.key + x.closed_at}>{/* A finding dismissed in GitLab leaves the list too, and GitLab does not say which it was. */}
                  {x.key.startsWith("CVE-") ? <span className="badge tone-pass">Corrigée</span> : <span className="badge tone-pass" title="Corrigée, ou rejetée dans GitLab">Fermée</span>} {x.key.startsWith("CVE-") ? <Link to={`/vulnerabilites/cve/${encodeURIComponent(x.key)}`} className="vuln-id">{x.key}</Link> : x.key}
                  <span className="muted small"> le {new Date(x.closed_at).toLocaleDateString("fr-FR")}{x.on_time === false ? ", après l'échéance" : ""}</span></li>))}</ul>
            </section>
          )}
          {p.dt && p.dt.length > 0 && <ProjectBricks bricks={p.dt} />}
          </>
        ) : tab === "a-faire" ? (
          <>
          {checks.isError && <QueryError q={checks} />}
          {wins.isError && <QueryError q={wins} />}
          {!!wins.data?.length && (
            <section className="next" aria-labelledby="patch-title">
              <h2 id="patch-title">Corriger les CVE</h2>
              <p className="card-sub">{wins.data.length > 1 ? `${wins.data.length} mises à jour` : "Une mise à jour"}, la plus urgente d'abord, avec les commandes à copier.</p>
              <UpdatesTable list={wins.data.slice(0, 3)} alone label="Mises à jour à faire" />
              {wins.data.length > 3 && <p><button type="button" className="link" onClick={() => openTab("vulnerabilites")}>Voir les {wins.data.length} mises à jour</button></p>}
            </section>
          )}
          <Todo url={url} instance={p.instance} targetLevel={p.target_level} checks={checks.data ?? []} />
          </>
        ) : (
          <>
          <History url={url} defaultBranch={p.default_branch} />
          <Branches url={url} project={p} busy={launch.isPending} onLaunch={(b) => launch.mutate(b === p.default_branch ? null : b)} />
          </>
        )}
      </section>
    </article>
    </div>
  );
}

/** What the last analysis changed against the previous one: the first question after a push, answered without opening the history. */
function Changes({ run }: { run: number }) {
  const diff = useQuery({ queryKey: ["diff", run, "succeeded"], queryFn: () => api<Diff>(`/runs/${run}/diff`), retry: false, staleTime: 60_000 });
  const d = diff.data;
  // No previous analysis (or it cannot be read): nothing to compare, nothing said.
  if (!d || d.before.id === d.after.id) return null;
  const delta = d.comparable && d.after.score != null && d.before.score != null ? Math.round(d.after.score - d.before.score) : null;
  const n = (k: number, word: string) => `${k} preuve${k > 1 ? "s" : ""} ${word}${k > 1 ? "s" : ""}`;
  return (
    <p className="since small">
      Depuis l'analyse du {when(d.before.finished_at)} :{" "}
      {!d.gained.length && !d.lost.length && !d.changed.length ? <span className="muted">aucune preuve n'a changé</span> : <>
        {d.gained.length > 0 && <span className="t-pass">{n(d.gained.length, "validée")}</span>}
        {d.gained.length > 0 && d.lost.length > 0 && ", "}
        {d.lost.length > 0 && <span className="t-fail">{n(d.lost.length, "perdue")}</span>}
        {d.changed.length > 0 && <>{d.gained.length + d.lost.length > 0 && ", "}{d.changed.length} autre{d.changed.length > 1 ? "s" : ""} changement{d.changed.length > 1 ? "s" : ""}</>}
      </>}
      {delta != null && delta !== 0 && <>, score <span className={delta > 0 ? "t-pass" : "t-fail"}>{delta > 0 ? "+" : ""}{delta}</span></>}
      {" · "}<Link to={`/r/${run}`}>Voir les changements</Link>
    </p>
  );
}

/** What a check found, and its two ways out: the change made for you in GitLab, or the steps to do it yourself. */
function FixTools({ url, instance, check, about, fixable }: { url: string; instance: string; check: Check | undefined; about: string; fixable: ReturnType<typeof useFixable> }) {
  if (!check) return null;
  const offer = fixable.get(check.id);
  return (
    <div className="step-tools">
      {offer && <FixIt url={url} instance={instance} check={check.id} kind={offer.kind} />}
      <FixGuide fix={check.fix} about={about} />
    </div>
  );
}

/** One evidence of a practice: its result, what was found, and its fix when the team can act. */
function Evidence({ c, r, tools }: { c: Check; r: CheckResult | undefined; tools: ReactNode }) {
  const out = c.scope?.decision === "excluded";
  return (
    <li>
      {r && !out ? <CheckMark status={r.status} /> : <span className="check-mark" />}
      <div>
        <span className="ev-title" title={c.id}>{c.title}</span>
        <span className="muted small"> · {source(c.source)}{c.kind === "hint" && <span title="Déduit d'un nom de fichier ou de job, pas d'une preuve : à confirmer par l'équipe."> · indice, à confirmer</span>}</span>
        <p className="small">{out ? <><span className="badge tone-not_applicable">Écartée</span> {c.scope!.reason}</> : r ? <>{r.message}{r.reused && <span className="muted"> (inchangé depuis l'analyse précédente)</span>}</> : <span className="muted">Non collectée</span>}
          {/* An undetermined result is a source not plugged in, not a fault of the project. */}
          {!out && r?.status === "unknown" && <span className="muted"> Hors de la main de l'équipe : la source n'a pas pu être lue. N'abaisse pas le score.</span>}</p>
        {!out && r?.status === "fail" && tools}
      </div>
    </li>
  );
}

function Activities({ project, url, checks, results, activities, expanded }: { project: P; url: string; checks: Check[]; results: Record<string, CheckResult>; activities: Activity[]; expanded: boolean }) {
  const fixable = useFixable(url);
  // Every evidence green and the practice still partial: the practice it rests on is missing, and the roadmap knows which.
  const roadmap = useQuery({ queryKey: ["roadmap", url], queryFn: () => api<RoadmapItem[]>(`${url}/roadmap`), enabled: !!project.last_run });
  const capped = new Map((roadmap.data ?? []).filter((i) => i.status === "partial").map((i) => [i.activity, i.blocked_by]));
  const byDimension = new Map<string, Activity[]>();
  for (const a of activities) byDimension.set(a.dimension, [...(byDimension.get(a.dimension) ?? []), a]);
  // A dimension's score goes with its coverage too: share of its counted activities actually measured.
  const coverage = (list: Activity[]) => {
    const counted = list.filter((a) => a.level <= project.target_level && !["not_applicable", "out_of_scope"].includes(project.statuses?.[a.name]?.status ?? ""));
    const measured = counted.filter((a) => project.statuses?.[a.name] && project.statuses[a.name].status !== "unknown");
    return counted.length ? Math.round((100 * measured.length) / counted.length) : 0;
  };
  // The perimeter's average beside the project on the radar: the same query as the dashboard, shared from its cache.
  const summary = useQuery({ queryKey: ["projects-summary", ""], queryFn: () => api<Summary>("/projects/summary?"), staleTime: 30_000 });
  const sorted = [...byDimension].sort();
  const anchor = (d: string) => `dsomm-${d.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  // Opens on what is left to do: the practices already in place are one click away.
  const [show, setShow] = useState<ActFilter>(() => activities.some((a) => a.level <= project.target_level && ACT_FILTER.todo.includes((project.statuses?.[a.name]?.status ?? "unknown") as ActivityStatus)) ? "todo" : "all");
  const [inTarget, setInTarget] = useState(true);
  const { sort, toggle } = useSort<"name" | "level" | "status">({ key: "level", dir: "asc" });
  // The practices whose evidences are shown; a link to the former evidence list opens them all.
  const [open, setOpen] = useState(() => new Set(expanded ? activities.map((a) => a.name) : []));
  const flip = (name: string) => setOpen((o) => { const n = new Set(o); if (!n.delete(name)) n.add(name); return n; });
  const statusOf = (a: Activity) => (project.statuses?.[a.name]?.status ?? "unknown") as ActivityStatus;
  const scoped = activities.filter((a) => !inTarget || a.level <= project.target_level);
  const count = (f: ActFilter) => scoped.filter((a) => ACT_FILTER[f].includes(statusOf(a))).length;
  const keep = (a: Activity) => (!inTarget || a.level <= project.target_level) && ACT_FILTER[show].includes(statusOf(a));
  const order = compareBy<Activity, "name" | "level" | "status">(sort, (a, k) => (k === "name" ? practice(a.name) : k === "level" ? a.level : SEVERITY.indexOf(statusOf(a))),
    (a, b) => a.level - b.level || a.name.localeCompare(b.name));
  const visible = activities.filter(keep);
  const allOpen = visible.length > 0 && visible.every((a) => open.has(a.name));
  return (
    <>
      <div className="overview">
        <Radar title="Profil DSOMM" axes={sorted.map(([d]) => d)} series={[
          { label: "Ce projet", values: project.by_dimension ?? {}, tone: "main" },
          ...(summary.data ? [{ label: "Moyenne de votre périmètre", values: summary.data.dimensions, tone: "ref" as const }] : []),
        ]} />
        <nav className="bento" aria-label="Dimensions DSOMM">
          {sorted.map(([dimension, list]) => (
            <a key={dimension} href={`#${anchor(dimension)}`} className="dim-card">
              <Score score={project.by_dimension?.[dimension] ?? null} coverage={coverage(list)} size="lg" />
              <span className="dim-name" title={dimension}>{dimLabel(dimension)}</span>
            </a>
          ))}
        </nav>
      </div>
      <div className="table-tools acts-tools">
        <StatusFilter label="Filtrer les pratiques par état" value={show} onChange={setShow} options={[
          { value: "all", label: "Toutes", count: count("all") },
          { value: "todo", label: "À mettre en place", count: count("todo"), tone: "fail" },
          { value: "unknown", label: "Indéterminées", count: count("unknown"), tone: "unknown" },
          { value: "done", label: "En place", count: count("done"), tone: "pass" },
        ]} />
        <label className="chip"><input type="checkbox" checked={inTarget} onChange={(e) => setInTarget(e.target.checked)} />
          Jusqu'au niveau cible {project.target_level} seulement</label>
        {visible.length > 0 && <button type="button" className="secondary acts-all" onClick={() => setOpen(new Set(allOpen ? [] : visible.map((a) => a.name)))}>{allOpen ? "Tout replier" : "Tout déplier"}</button>}
      </div>
      {fixable.size > 0 && <FixItNote />}
      {sorted.filter(([, list]) => list.some(keep)).length === 0 && <p className="empty">Aucune pratique ne correspond à ce filtre.</p>}
      {sorted.filter(([, list]) => list.some(keep)).map(([dimension, list]) => {
        const s = project.by_dimension?.[dimension];
        return (
          <section key={dimension} className="group" id={anchor(dimension)}>
            <h2 title={dimension}>{dimLabel(dimension)} <span className="muted small">{s != null ? `${Math.round(s)}/100 · ${coverage(list) === 100 ? "tout vérifié" : `vérifiée à ${coverage(list)} %`}` : "rien de mesuré"}</span></h2>
            <div className="table-scroll">
              <table className="t-fixed t-acts" aria-label={dimLabel(dimension)}>
                <thead><tr>
                  <SortTh k="name" label="Pratique DSOMM" sort={sort} onSort={toggle} />
                  <SortTh k="level" label="Niveau" sort={sort} onSort={toggle} className="num" />
                  <SortTh k="status" label="État" sort={sort} onSort={toggle} />
                  <th scope="col">Preuves</th>
                </tr></thead>
                <tbody>
                  {list.filter(keep).sort(order).map((a) => {
                    const st = project.statuses?.[a.name];
                    const mine = checks.filter((c) => c.activity === a.name);
                    const n = (status: CheckResult["status"]) => mine.filter((c) => c.scope?.decision !== "excluded" && results[c.id]?.status === status).length;
                    const [fail, unknown, pass] = [n("fail"), n("unknown"), n("pass")];
                    const cap = mine.length > 0 && pass === mine.length ? capped.get(a.name) ?? [] : [];
                    const shown = open.has(a.name);
                    return (
                      <Fragment key={a.name}>
                      <tr>
                        <td className="cell-main"><button type="button" className="act-toggle" aria-expanded={shown} aria-controls={shown ? anchor(a.name) : undefined} title={a.name} onClick={() => flip(a.name)}>{practice(a.name)}</button></td>
                        <td className="num">{a.level}</td>
                        <td>{st ? <ActivityBadge status={st.status as ActivityStatus} toConfirm={st.to_confirm} /> : <span className="muted">Non évaluée</span>}</td>
                        <td className="small act-sum">
                          {fail > 0 && <span className="t-fail">{fail} à corriger</span>}
                          {unknown > 0 && <span>{unknown} indéterminée{unknown > 1 ? "s" : ""}</span>}
                          {pass > 0 && <span className="muted">{pass} validée{pass > 1 ? "s" : ""}</span>}
                          {cap.length > 0 && <span>en attente d'un prérequis</span>}
                          {fail + unknown + pass === 0 && <span className="muted">—</span>}
                        </td>
                      </tr>
                      {shown && <tr className="act-detail" id={anchor(a.name)}><td colSpan={4}>
                        {why(a.name) && <p className="why">{why(a.name)}</p>}
                        {/* What blocks comes first, then what could not be read, then what already passes. */}
                        <ul className="act-checks">
                          {cap.length > 0 && <li><CheckMark status="unknown" /><div>Partielle tant que manque : {cap.map(practice).join(", ")}</div></li>}
                          {[...mine].sort((x, y) => RESULT.indexOf(results[x.id]?.status) - RESULT.indexOf(results[y.id]?.status)).map((c) => (
                            <Evidence key={c.id} c={c} r={results[c.id]} tools={<FixTools url={url} instance={project.instance} check={c} about={c.title} fixable={fixable} />} />))}
                          {mine.length === 0 && <li><span className="check-mark" /><div className="muted">Aucune preuve automatique pour cette pratique.</div></li>}
                        </ul>
                      </td></tr>}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        );
      })}
    </>
  );
}

/** The project's own open vulnerabilities, most urgent first; each opens its tracking sheet. */
function ProjectVulns({ project, count, wins }: { project: P; count: number; wins: DtQuickWin[] }) {
  const list = useQuery({ queryKey: ["vulns", "project", project.instance, project.path],
    queryFn: () => api<{ items: VulnItem[] }>(`/vulnerabilities?${new URLSearchParams({ instance: project.instance, project: project.path })}`) });
  if (list.isError) return <QueryError q={list} />;
  if (!list.data) return <Skeleton lines={4} label="Chargement des vulnérabilités…" />;
  const rows = list.data.items.length;
  // The version the update aims for, the same as above: the one that fixes every CVE of the dependency.
  const fixedIn = new Map(wins.filter((w) => w.target).flatMap((w) => w.keys.filter((k) => k.fix === "fixed").map((k) => [k.key, `${w.component.split(":").at(-1)} → ${k.gone ? w.target : w.beyond}`])));
  return (
    <>
    <h3 className="vulns-sub">Le détail, faille par faille</h3>
    <table aria-label="Vulnérabilités ouvertes du projet" className="vuln-table cve-list cve-list-wide">
      <colgroup><col /><col className="w-sev" /><col className="w-prio" /><col className="w-due" /><col className="w-age" /></colgroup>
      <thead><tr><th scope="col">Identifiant</th><th scope="col">Sévérité</th><th scope="col">Réponse et exploitation</th><th scope="col">Échéance</th><th scope="col">Ouverte depuis</th></tr></thead>
      <tbody>
        {list.data.items.map((v) => (
          <tr key={v.key}>
            <td><Link to={`/vulnerabilites/cve/${encodeURIComponent(v.key)}`} className={v.cve ? "vuln-id" : undefined}>{v.cve ? v.key : v.title}</Link>
              {v.cve && <span className="muted small vuln-title" title={v.title}>{v.title}</span>}
              {fixedIn.has(v.key) && <span className="small vuln-title">Correctif disponible : {fixedIn.get(v.key)}</span>}</td>
            <td><SevTag s={v.severity} /></td>
            <td><Response r={v.response} /> <Exploitation kev={v.kev} epss={v.epss} /></td>
            <td>{v.deadline_at ? <Due at={Date.parse(v.deadline_at)} /> : <span className="muted small">sans délai</span>}</td>
            <td><Since at={v.detected_at} /> <New at={v.detected_at} /></td>
          </tr>
        ))}
      </tbody>
    </table>
    {rows < count && <p className="muted small">{rows} ligne{rows > 1 ? "s" : ""} pour {count} vulnérabilités : une ligne par CVE, quand GitLab en compte une par emplacement (fichier, image, composant){count > 100 ? " ; au-delà de 100, les moins sévères ne sont pas listées" : ""}.</p>}
    </>
  );
}

/** The plan: the three actions that can start now, then the rest, by level. */
function Todo({ url, instance, targetLevel, checks }: { url: string; instance: string; targetLevel: number; checks: Check[] }) {
  const byId = new Map(checks.map((c) => [c.id, c]));
  const fixable = useFixable(url);
  const items = useQuery({ queryKey: ["roadmap", url], queryFn: () => api<RoadmapItem[]>(`${url}/roadmap`) });
  const [level, setLevel] = useState("all");
  const [copied, setCopied] = useState("");
  if (items.isError) return <QueryError q={items} />;
  if (!items.data) return <Skeleton lines={16} label="Chargement du plan…" />;
  if (!items.data.length) return <p className="empty"><strong className="t-pass">Niveau cible {targetLevel} atteint : rien à faire.</strong></p>;
  // Work that can start now first: a step waiting for a missing prerequisite is not where a team starts.
  const first = [...items.data].sort((a, b) => a.blocked_by.length - b.blocked_by.length).slice(0, 3);
  const rest = items.data.filter((a) => !first.includes(a));
  const levels = [...new Set(rest.map((a) => a.level))].sort();
  const shown = rest.filter((a) => level === "all" || a.level === +level);
  // The plan as a GitLab checklist: pasted into an issue, the team ticks it off there.
  const copy = async () => {
    const md = items.data.map((a) => a.steps.map((st) => `- [ ] ${st.action ?? st.message} (${practice(a.activity)}, niveau ${a.level})`).join("\n")).join("\n");
    try { await copyText(md); setCopied("Plan copié : collez-le dans une issue GitLab."); }
    catch { setCopied("Copie refusée par le navigateur."); }
  };
  const plan = (list: RoadmapItem[], start = 1) => (
    <ol className="todo" start={start}>
      {list.map((a) => (
        <li key={a.activity}>
          <h3><span title={a.activity}>{practice(a.activity)}</span> <span className="muted small">niveau {a.level}{a.status === "partial" ? " · partielle" : ""}</span></h3>
          {why(a.activity) && <p className="why">{why(a.activity)}</p>}
          {a.blocked_by.length > 0 && <p className="muted small">D'abord : {a.blocked_by.map(practice).join(", ")}</p>}
          {a.steps.length === 0 && a.blocked_by.length > 0 && <p>Ses preuves sont validées : elle reste partielle tant que {a.blocked_by.length > 1 ? "ces prérequis ne sont pas en place" : "ce prérequis n'est pas en place"}.</p>}
          {a.steps.map((s) => (
            <div key={s.check} className="step">
              <p>{s.action ?? s.message} <Tier fix={byId.get(s.check)?.fix} /></p>
              {s.action && s.message && <p className="muted small">Constat : {s.message}</p>}
              <FixTools url={url} instance={instance} check={byId.get(s.check)} about={s.action ?? s.message} fixable={fixable} />
            </div>
          ))}
        </li>
      ))}
    </ol>
  );
  return (
    <>
      {fixable.size > 0 && <FixItNote />}
      <section className="next" aria-labelledby="next-title">
        <h2 id="next-title">Mettre en place les pratiques</h2>
        <p className="card-sub">Commencez par ces trois-là : rien ne les bloque. Une correction fusionnée est vérifiée à l'analyse suivante, une dizaine de minutes après si le webhook GitLab est branché, sinon la nuit même.</p>
        {plan(first)}
      </section>
      <section className="next" aria-label="Le reste du plan">
      <div className="todo-tools">
        {rest.length > 0 && <>
          <h2>Ensuite</h2>
          <StatusFilter label="Niveau" value={level} onChange={setLevel}
            options={[{ value: "all", label: "Tout", count: rest.length }, ...levels.map((l) => ({ value: String(l), label: `Niveau ${l}`, count: rest.filter((a) => a.level === l).length }))]} />
        </>}
        <button type="button" className="secondary" onClick={copy}>Copier tout le plan en liste de tâches</button>
        <span className="muted small" role="status">{copied}</span>
      </div>
      {shown.length > 0 && plan(shown, 4)}
      </section>
    </>
  );
}

/** Every branch of the repository with its latest analysis: compare a branch with the reference and analyse it again in one click. */
function Branches({ url, project, busy, onLaunch }: { url: string; project: P; busy: boolean; onLaunch: (branch: string) => void }) {
  const gitlab = useQuery({ queryKey: ["branches", url], queryFn: () => api<Branch[]>(`${url}/branches`), staleTime: 60_000 });
  const scores = useQuery({ queryKey: ["branch-scores", url], queryFn: () => api<BranchScore[]>(`${url}/branch-scores`) });
  const [filter, setFilter] = useState("");
  if (scores.isError) return <QueryError q={scores} />;
  // The branches already analysed show at once: GitLab's own list may take long to come, or never.
  if (!scores.data) return <Skeleton lines={4} label="Chargement des branches…" />;
  const byName = new Map(scores.data.map((b) => [b.branch, b]));
  const live = gitlab.data ?? [];
  // GitLab's branches first (reference on top), then analysed branches since deleted in GitLab.
  const names = [...live.map((b) => b.name), ...scores.data.map((b) => b.branch).filter((n) => !live.some((b) => b.name === n))];
  const ref = byName.get(project.default_branch ?? "")?.score ?? project.score;
  const shown = names.filter((n) => n.toLowerCase().includes(filter.toLowerCase()));
  return (
    <section className="group" aria-labelledby="branches-title">
      <h2 id="branches-title">Branches <span className="muted small">{names.length}</span></h2>
      <p className="panel-intro">Les branches du dépôt et la dernière analyse de chacune ; l'écart se lit par rapport à la branche de référence <code>{project.default_branch}</code>. Les analyses de branche sont gardées le temps réglé par l'administrateur.</p>
      {gitlab.isLoading && <p className="muted small" role="status">Lecture des branches dans GitLab…</p>}
      {gitlab.isError && <p className="notice">Liste des branches GitLab indisponible pour le moment : seules les branches déjà analysées sont affichées.</p>}
      {names.length > 8 && (
        <label className="search branch-filter"><span>Branche</span>
          <input type="search" autoComplete="off" spellCheck={false} placeholder="main, release…" value={filter} onChange={(e) => setFilter(e.target.value)} /></label>
      )}
      <div className="table-scroll">
        <table aria-label="Branches">
          <thead><tr><th scope="col">Branche</th><th scope="col">Dernier commit</th><th scope="col">Score</th><th scope="col">Écart</th><th scope="col">Dernière analyse</th>{project.can_launch && <th scope="col"><span className="sr-only">Action</span></th>}</tr></thead>
          <tbody>
            {shown.map((name) => {
              const g = live.find((b) => b.name === name), s = byName.get(name);
              const active = s && ACTIVE.includes(s.last_status);
              // No gap between two catalogues: part of it would be the catalogue's, not the branch's.
              const delta = s?.score != null && ref != null && s.comparable && name !== project.default_branch ? Math.round(s.score - ref) : null;
              return (
                <tr key={name}>
                  <td><code>{name}</code>{g?.default && <span className="badge tone-not_applicable branch-tag">référence</span>}
                    {g?.protected && !g.default && <span className="badge tone-not_applicable branch-tag">protégée</span>}
                    {!g && gitlab.data && <span className="muted small"> · supprimée dans GitLab</span>}</td>
                  <td>{g ? when(g.committed_at) : "—"}</td>
                  <td>{s?.score != null ? <Link to={`/r/${s.run_id}`}><Score score={s.score} coverage={s.coverage} /><span className="sr-only"> : analyse de {name}</span></Link> : <span className="muted small">jamais analysée</span>}</td>
                  <td>{delta == null ? (s?.score != null && !s.comparable && name !== project.default_branch ? <span className="muted small" title="Analysée avec un autre catalogue de preuves que la référence : relancez l'analyse pour comparer">non comparable</span> : "") : <span className={delta < 0 ? "t-fail" : delta > 0 ? "t-pass" : "muted"}>{delta > 0 ? "+" : ""}{delta}</span>}</td>
                  <td>{s ? <>{s.last_status === "succeeded" ? when(s.finished_at) : <span className={`badge ${active ? "tone-running" : "tone-fail"}`}>{RUN_LABEL[s.last_status]}</span>}</> : "—"}</td>
                  {project.can_launch && <td>{g && <button type="button" className="secondary" disabled={busy || active} onClick={() => onLaunch(name)}>{active ? "En cours…" : "Analyser"}</button>}</td>}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function History({ url, defaultBranch }: { url: string; defaultBranch: string | null }) {
  const [all, setAll] = useState(false);
  const runs = useQuery({ queryKey: ["runs", url], queryFn: () => api<{ items: Run[] }>(`${url}/runs`) });
  if (runs.isError) return <QueryError q={runs} />;
  if (!runs.data) return <Skeleton />;
  if (!runs.data.items.length) return <p className="empty">Aucune analyse pour l'instant.</p>;
  return (
    <>
      <ScoreChart runs={runs.data.items.filter((r) => r.branch === defaultBranch)} />
      <section className="group" aria-labelledby="runs-title">
      <h2 id="runs-title">Analyses <span className="muted small">{runs.data.items.length}</span></h2>
      <div className="table-scroll">
        <table aria-label="Analyses">
          <thead><tr><th scope="col">Date</th><th scope="col">Déclencheur</th><th scope="col">Branche</th><th scope="col">Statut</th><th scope="col">Score</th></tr></thead>
          <tbody>
            {runs.data.items.slice(0, all ? undefined : 10).map((r) => (
              <tr key={r.id}>
                <td><Link to={`/r/${r.id}`}>{when(r.created_at)}</Link></td>
                <td>{r.trigger === "user" ? `à la demande${r.requested_by ? ` (${r.requested_by})` : ""}` : TRIGGER[r.trigger] ?? r.trigger}</td>
                <td><code>{r.branch}</code></td>
                <td>{RUN_LABEL[r.status]}{r.error && <span className="muted small"> — {r.error}</span>}</td>
                <td>{r.score != null ? `${Math.round(r.score)}/100 · couverture ${Math.round(r.coverage ?? 0)} %` : "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!all && runs.data.items.length > 10 && <button type="button" className="link" onClick={() => setAll(true)}>Voir les {runs.data.items.length} analyses</button>}
      </section>
    </>
  );
}

/** The GitLab licence a fix needs, said before the guide is opened: Free users see at once what they cannot do. */
function Tier({ fix }: { fix?: Check["fix"] }) {
  return fix?.tier ? <span className="badge tone-warn tier">GitLab {fix.tier}</span> : null;
}
