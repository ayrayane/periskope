// Project page: score and coverage first, the launch button for maintainers, then activities, checks, to-do and history.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Activity, ActivityStatus, api, ApiError, Branch, BranchScore, DEMO, Check, CheckResult, Diff, DtQuickWin, Project as P, projectUrl, RoadmapItem, Run, Sla, Summary, VulnItem } from "../api";
import BranchPicker from "../components/BranchPicker";
import ScoreChart from "../components/ScoreChart";
import FixGuide from "../components/FixGuide";
import FixIt, { type FixOffer } from "../components/FixIt";
import GroupNav, { ScopeCrumbs, useScopeData } from "../components/GroupNav";
import { Help } from "../components/Help";
import { compareBy, SortTh, StatusFilter, useSort } from "../components/TableTools";
import { ActivityBadge, ago, CheckBadge, CheckMark, NotFound, PracticeCounts, QueryError, RUN_LABEL, Score, Skeleton, TRIGGER, when } from "../components/status";
import { ProjectBricks } from "../components/Dtrack";
import { Age, Exploitation, NOT_MEASURED, Response, SevTag, total, VulnBar } from "../components/Vulns";
import { ScopeEditor } from "./Scope";
import { dimension as dimLabel, practice } from "../labels";
import Radar from "../components/Radar";

const TABS = [
  ["activites", "Pratiques"],
  ["preuves", "Preuves"],
  ["a-faire", "À faire"],
  ["vulnerabilites", "Vulnérabilités"],
  ["branches", "Branches"],
  ["historique", "Historique"],
  ["cadrage", "Cadrage"],
] as const;
type Tab = (typeof TABS)[number][0];
const SOURCE: Record<string, string> = { "API projet": "GitLab", "Dépôt": "Dépôt", SonarQube: "SonarQube" };
const ACTIVE = ["queued", "running"];
// Most urgent first when sorting by state.
const SEVERITY: ActivityStatus[] = ["not_implemented", "partial", "unknown", "implemented", "not_applicable", "out_of_scope"];
type ActFilter = "all" | "todo" | "unknown" | "done";
const ACT_FILTER: Record<ActFilter, ActivityStatus[]> = {
  all: SEVERITY, todo: ["not_implemented", "partial"], unknown: ["unknown"], done: ["implemented"],
};
type CheckFilter = "all" | "fail" | "unknown" | "pass" | "other";
const CHECK_ORDER: CheckFilter[] = ["fail", "unknown", "pass", "other"];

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

  const landed = useMemo(() => params.get("vue"), [url]);

  const project = useQuery({ queryKey: ["project", url], queryFn: () => api<P>(url) });
  const scope = useScopeData();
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
  const tabs = TABS.filter(([key]) => (key !== "cadrage" || p.can_launch) && (p.last_run || !["activites", "preuves", "a-faire"].includes(key)) && (key !== "vulnerabilites" || p.last_run || p.vulns || p.dt));
  const asked = params.get("vue") as Tab | null;
  const tab: Tab = tabs.some(([k]) => k === asked) ? asked! : tabs[0][0];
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
      <ScopeCrumbs instance={p.instance} namespace={p.namespace_path} instances={scope.instances} />
      <header className="project-head banner">
        <div>
          <div className="title-row">
            <h1 id="project-title" tabIndex={-1}>{p.path.split("/").at(-1)}</h1>
            {gitlab && !DEMO && <a className="gitlab-link" href={`${gitlab.url.replace(/\/$/, "")}/${p.path}`} target="_blank" rel="noreferrer">Ouvrir dans GitLab ↗<span className="sr-only"> (nouvel onglet)</span></a>}
          </div>
          <p className="muted">
            <span className="mono">{p.path}</span>{gitlab && <> sur {gitlab.name}</>} · branche de référence <code>{p.default_branch}</code> · niveau cible {p.target_level}
            {p.last_run && <> · analysé <time dateTime={p.last_run.finished_at ?? undefined} title={when(p.last_run.finished_at)}>{p.last_run.finished_at ? ago(p.last_run.finished_at) : "—"}</time> sur {gitlab && !DEMO ? <a href={`${gitlab.url.replace(/\/$/, "")}/${p.path}/-/commit/${p.last_run.commit_sha}`} target="_blank" rel="noreferrer"><code>{p.last_run.commit_sha.slice(0, 8)}</code><span className="sr-only"> (commit dans GitLab, nouvel onglet)</span></a> : <code>{p.last_run.commit_sha.slice(0, 8)}</code>}</>}
          </p>
          {p.last_run && <Since run={p.last_run.id} />}
        </div>
        <div className="head-score">
          <Score score={p.score} coverage={p.coverage} size="lg" />
          {counts ? <PracticeCounts p={counts} onMissing={() => openTab("a-faire")} />
            : p.last_run && activities.isLoading && <Skeleton lines={3} label="Chargement des pratiques…" />}
          {p.score != null && <span className="muted small">Comment lire ces chiffres <Help term="chiffres" label="le score et la couverture" /></span>}
        </div>
      </header>

      <div className="run-bar">
        {p.can_launch && (
          <>
            <BranchPicker key={url} url={url} value={p.default_branch ?? ""} onChange={(b, invalid) => { setBranch(b); setBranchInvalid(invalid); }} />
            <button type="button" className="primary" disabled={launch.isPending || branchInvalid || (running && !onBranch)}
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
      {p.last_error && <p className="notice">Dernière analyse impossible : {p.last_error}. Le score affiché reste celui de la dernière analyse réussie.</p>}

      {!p.last_run && <p className="empty">Pas encore analysé : il le sera à la prochaine revue nocturne{p.can_launch ? ", ou dès maintenant avec « Lancer une analyse »" : ". Un mainteneur du projet peut aussi la lancer d'ici"}.</p>}
      {/* A link to one view (?vue=) shows it first; these steps open the « À faire » tab anyway. */}
      {p.last_run && !landed && <NextSteps project={p} url={url} activities={activities.data?.items ?? []} checks={checks.data ?? []} onAll={() => openTab("a-faire")} />}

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
        ) : tab === "branches" ? (
          <Branches url={url} project={p} busy={launch.isPending} onLaunch={(b) => launch.mutate(b === p.default_branch ? null : b)} />
        ) : tab === "activites" ? (
          <>
          <p className="panel-intro">Les pratiques DevSecOps attendues <Help term="activite" label="une pratique" /> et leur état <Help term="statuts" label="les statuts" />, rangées par dimension.</p>
          {/* Mounted once the catalogue is in: its filter opens on what is left to do, which it cannot tell from an empty list. */}
          {activities.isError && <QueryError q={activities} />}
          {activities.isLoading && <Skeleton lines={8} label="Chargement des pratiques…" />}
          {activities.data && <Activities project={p} url={url} checks={checks.data ?? []} results={results} activities={activities.data.items} />}
          </>
        ) : tab === "preuves" ? (
          <>
          <p className="panel-intro">Chaque contrôle automatique <Help term="preuve" label="une preuve" />, ce qu'il a constaté et, s'il échoue, comment le corriger.
            Un résultat faux ou sans objet pour ce projet ? Un mainteneur l'écarte avec son motif dans l'onglet Cadrage : le motif et son auteur restent visibles.</p>
          {checks.isError && <QueryError q={checks} />}
          {checks.isLoading && <Skeleton lines={8} label="Chargement des preuves…" />}
          {checks.data && <Checks results={results} checks={checks.data} url={url} instance={p.instance} />}
          </>
        ) : tab === "vulnerabilites" ? (
          <>
          <section className="card vulns vulns-project" aria-labelledby="vulns-title">
            <h2 id="vulns-title">Vulnérabilités ouvertes {p.vulns && <span className="muted">{total(p.vulns)}</span>}</h2>
            {p.vulns ? <VulnBar v={p.vulns} /> : <p className="muted">{NOT_MEASURED}</p>}
            {p.vulns && total(p.vulns) > 0 && <ProjectVulns project={p} count={total(p.vulns)} />}
            {p.dt && <p className="muted small">Dépendances et images d'après Dependency-Track ; code, secrets et application d'après GitLab. <Link to={`/vulnerabilites?vue=projets&q=${encodeURIComponent(p.path)}`}>Voir ce projet dans la page Vulnérabilités</Link></p>}
            {!p.dt && results["gitlab.sbom_artifact"]?.status === "fail" && <p className="notice">Aucun SBOM CycloneDX publié par le pipeline : GitLab ne peut pas rapprocher les dépendances des CVE, un zéro ici ne prouve rien.</p>}
            {p.vulns && gitlab?.enterprise && !DEMO && <a href={`${gitlab.url.replace(/\/$/, "")}/${p.path}/-/security/vulnerability_report`} target="_blank" rel="noreferrer">Voir le détail dans GitLab ↗<span className="sr-only"> (nouvel onglet)</span></a>}
            {p.vulns && total(p.vulns) > 0 && <p className="small false-positive"><strong>Faux positif ou risque accepté ?</strong>{" "}
              {p.dt ? <>Déclarez-le dans le fichier VEX du dépôt <Help term="vex" label="VEX" /> (justification, ou exception avec échéance) : Dependency-Track le relit et la CVE sort des comptes.</>
                : <>Dans le rapport de vulnérabilités de GitLab, ouvrez la vulnérabilité et passez-la à « Rejetée » avec sa raison (faux positif, risque accepté…) : elle sort des comptes à la synchronisation suivante.</>}</p>}
          </section>
          {p.dt && p.dt.length > 0 && <ProjectBricks bricks={p.dt} />}
          </>
        ) : tab === "a-faire" ? (
          <>
          <p className="panel-intro">Le plan pour atteindre le niveau cible <Help term="cible" label="le niveau cible" />, dans l'ordre : niveaux bas et prérequis d'abord.</p>
          <Todo url={url} targetLevel={p.target_level} checks={checks.data ?? []} />
          </>
        ) : (
          <History url={url} defaultBranch={p.default_branch} />
        )}
      </section>
    </article>
    </div>
  );
}

/** What the last analysis changed against the previous one: the first question after a push, answered without opening the history. */
function Since({ run }: { run: number }) {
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

function Activities({ project, url, checks, results, activities }: { project: P; url: string; checks: Check[]; results: Record<string, CheckResult>; activities: Activity[] }) {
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
  const anchor = (d: string) => `dim-${d.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  // Opens on what is left to do: the practices already in place are one click away.
  const [show, setShow] = useState<ActFilter>(() => activities.some((a) => a.level <= project.target_level && ACT_FILTER.todo.includes((project.statuses?.[a.name]?.status ?? "unknown") as ActivityStatus)) ? "todo" : "all");
  const [inTarget, setInTarget] = useState(true);
  const { sort, toggle } = useSort<"name" | "level" | "status">({ key: "level", dir: "asc" });
  const statusOf = (a: Activity) => (project.statuses?.[a.name]?.status ?? "unknown") as ActivityStatus;
  const scoped = activities.filter((a) => !inTarget || a.level <= project.target_level);
  const count = (f: ActFilter) => scoped.filter((a) => ACT_FILTER[f].includes(statusOf(a))).length;
  const keep = (a: Activity) => (!inTarget || a.level <= project.target_level) && ACT_FILTER[show].includes(statusOf(a));
  const order = compareBy<Activity, "name" | "level" | "status">(sort, (a, k) => (k === "name" ? practice(a.name) : k === "level" ? a.level : SEVERITY.indexOf(statusOf(a))),
    (a, b) => a.level - b.level || a.name.localeCompare(b.name));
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
      </div>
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
                    return (
                      <tr key={a.name}>
                        <td className="cell-main" title={a.name}>{practice(a.name)}</td>
                        <td className="num">{a.level}</td>
                        <td>{st ? <ActivityBadge status={st.status as ActivityStatus} toConfirm={st.to_confirm} /> : <span className="muted">Non évaluée</span>}</td>
                        {/* Each evidence with its result; a failing one opens its fix right here, without going through the Preuves tab. */}
                        {/* What blocks comes first with its fix; the evidences already passing fold into one line. */}
                        <td className="small"><ul className="act-checks">{mine.filter((c) => results[c.id]?.status !== "pass" || c.scope?.decision === "excluded").map((c) => {
                          const r = c.scope?.decision === "excluded" ? undefined : results[c.id];
                          return <li key={c.id}>{r ? <CheckMark status={r.status} /> : <span className="check-mark" />}<span>{c.title}</span>
                            {r?.status === "fail" && <FixGuide fix={c.fix} about={c.title} />}</li>;
                        })}
                          {(() => {
                            const ok = mine.filter((c) => results[c.id]?.status === "pass" && c.scope?.decision !== "excluded");
                            return ok.length > 0 && <li className="muted" title={ok.map((c) => c.title).join("\n")}><CheckMark status="pass" /><span>{ok.length === mine.length ? ok.map((c) => c.title).join(" · ") : `${ok.length} autre${ok.length > 1 ? "s" : ""} preuve${ok.length > 1 ? "s" : ""} en place`}</span></li>;
                          })()}
                          {mine.length > 0 && mine.every((c) => results[c.id]?.status === "pass") && !!capped.get(a.name)?.length
                            && <li><CheckMark status="unknown" /><span>Plafonnée tant que manque : {capped.get(a.name)!.map(practice).join(", ")}</span></li>}
                        </ul></td>
                      </tr>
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

function Checks({ results, checks, url, instance }: { results: Record<string, CheckResult>; checks: Check[]; url: string; instance: string }) {
  const offer = useQuery({ queryKey: ["fixes", url], queryFn: () => api<FixOffer>(`${url}/fixes`) });
  const fixable = new Map((offer.data?.can_fix ? offer.data.items : []).map((i) => [i.check, i]));
  // Opens on what to fix when there is something to fix.
  const [show, setShow] = useState<CheckFilter>(() => (checks.some((c) => c.scope?.decision !== "excluded" && results[c.id]?.status === "fail") ? "fail" : "all"));
  const { sort, toggle } = useSort<"title" | "status">({ key: "status", dir: "asc" });
  const stateOf = (c: Check): CheckFilter => (c.scope?.decision === "excluded" ? "other" : !results[c.id] ? "other"
    : ({ fail: "fail", unknown: "unknown", pass: "pass", not_applicable: "other" } as const)[results[c.id].status]);
  const count = (f: CheckFilter) => checks.filter((c) => f === "all" || stateOf(c) === f).length;
  const order = compareBy<Check, "title" | "status">(sort, (c, k) => (k === "title" ? c.title : CHECK_ORDER.indexOf(stateOf(c))), (a, b) => a.title.localeCompare(b.title, "fr"));
  const bySource = new Map<string, Check[]>();
  for (const c of checks.filter((c) => show === "all" || stateOf(c) === show)) bySource.set(c.source, [...(bySource.get(c.source) ?? []), c]);
  return (
    <>
      <div className="table-tools">
        <StatusFilter label="Filtrer les preuves par résultat" value={show} onChange={setShow} options={[
          { value: "all", label: "Toutes", count: count("all") },
          { value: "fail", label: "À corriger", count: count("fail"), tone: "fail" },
          { value: "unknown", label: "Indéterminées", count: count("unknown"), tone: "unknown" },
          { value: "pass", label: "Validées", count: count("pass"), tone: "pass" },
          { value: "other", label: "Sans objet ou écartées", count: count("other") },
        ]} />
      </div>
      {bySource.size === 0 && <p className="empty">Aucune preuve ne correspond à ce filtre.</p>}
      {[...bySource].map(([source, list]) => (
        <section key={source} className="group">
          <h2>{SOURCE[source] ?? source} <span className="muted small">{list.length} preuve{list.length > 1 ? "s" : ""}</span></h2>
          <div className="table-scroll">
            <table aria-label={SOURCE[source] ?? source} className="t-fixed t-checks">
              <thead><tr>
                <SortTh k="title" label="Preuve" sort={sort} onSort={toggle} />
                <SortTh k="status" label="Résultat" sort={sort} onSort={toggle} />
                <th scope="col">Constat</th>
              </tr></thead>
              <tbody>
                {list.sort(order).map((c) => {
                  const r = results[c.id];
                  return (
                    <tr key={c.id}>
                      <td title={c.id} className="cell-main">{c.title}{c.kind === "hint" && <span className="muted small" title="Déduit d'un nom de fichier ou de job, pas d'une preuve : à confirmer par l'équipe."> · indice, à confirmer</span>}</td>
                      <td>{c.scope?.decision === "excluded" ? <span className="badge tone-not_applicable" title={c.scope.reason}>Écartée</span> : r ? <CheckBadge status={r.status} /> : <span className="muted">Non collectée</span>}</td>
                      <td>{c.scope?.decision === "excluded" ? <span className="muted">{c.scope.reason}</span> : r?.message}{r?.reused && <span className="muted small"> (inchangé depuis l'analyse précédente)</span>}
                        {/* A guide only where the team can act: an undetermined result is a source not plugged in, not a fault of the project. */}
                        {c.scope?.decision !== "excluded" && r?.status === "fail" && <>
                          {fixable.has(c.id) && <FixIt url={url} instance={instance} check={c.id} kind={fixable.get(c.id)!.kind} />}
                          <FixGuide fix={c.fix} about={c.title} /></>}
                        {c.scope?.decision !== "excluded" && r?.status === "unknown" && <span className="muted small"> Hors de la main de l'équipe : la source n'a pas pu être lue. N'abaisse pas le score.</span>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      ))}
    </>
  );
}

/** The project's own open vulnerabilities, most urgent first; each opens its tracking sheet. */
function ProjectVulns({ project, count }: { project: P; count: number }) {
  const list = useQuery({ queryKey: ["vulns", "project", project.instance, project.path],
    queryFn: () => api<{ items: VulnItem[]; sla_hours: Sla }>(`/vulnerabilities?${new URLSearchParams({ instance: project.instance, project: project.path })}`) });
  const wins = useQuery({ queryKey: ["dt-quickwins", "project", project.instance, project.path], enabled: !!project.dt,
    queryFn: () => api<DtQuickWin[]>(`/dt/quickwins?${new URLSearchParams({ instance: project.instance })}`),
    select: (all) => all.filter((w) => w.projects.some((x) => x.instance === project.instance && x.path === project.path)) });
  if (list.isError) return <QueryError q={list} />;
  if (!list.data) return <Skeleton lines={4} label="Chargement des vulnérabilités…" />;
  const rows = list.data.items.length;
  const fixedIn = Object.fromEntries((wins.data ?? []).flatMap((w) => w.keys.filter((k) => k.fixed_in).map((k) => [k.key, `${w.component.split(":").at(-1)} ${w.version} → ${k.fixed_in}`])));
  const mine = (wins.data ?? []).filter((w) => w.target);
  return (
    <>
    {mine.length > 0 && <div className="project-wins">
      <h3 className="vulns-sub">Mises à jour qui corrigent</h3>
      <ul className="plain small">{mine.map((w) => <li key={`${w.component}@${w.version}`}><span className="mono">{w.component}</span> {w.version} → <strong>{w.target}</strong> : corrige {w.fixed} CVE{w.exploited ? `, dont ${w.exploited} exploitée${w.exploited > 1 ? "s" : ""}` : ""}</li>)}</ul>
    </div>}
    <table aria-label="Vulnérabilités ouvertes du projet" className="vuln-table cve-list cve-list-wide">
      <colgroup><col /><col className="w-sev" /><col className="w-prio" /><col className="w-age" /></colgroup>
      <thead><tr><th scope="col">Identifiant</th><th scope="col">Sévérité</th><th scope="col">Réponse et exploitation</th><th scope="col">Ouverte depuis</th></tr></thead>
      <tbody>
        {list.data.items.map((v) => (
          <tr key={v.key}>
            <td><Link to={`/vulnerabilites/cve/${encodeURIComponent(v.key)}`} className={v.cve ? "vuln-id" : undefined}>{v.cve ? v.key : v.title}</Link>
              {v.cve && <span className="muted small vuln-title" title={v.title}>{v.title}</span>}
              {fixedIn[v.key] && <span className="small vuln-title t-pass">Corrigée par {fixedIn[v.key]}</span>}</td>
            <td><SevTag s={v.severity} /></td>
            <td><Response r={v.response} /> <Exploitation kev={v.kev} epss={v.epss} /></td>
            <td><Age since={v.detected_at} overdue={v.overdue > 0} deadline={list.data.sla_hours[v.response]} /></td>
          </tr>
        ))}
      </tbody>
    </table>
    {rows < count && <p className="muted small">{rows} ligne{rows > 1 ? "s" : ""} pour {count} vulnérabilités : une ligne par CVE, quand GitLab en compte une par emplacement (fichier, image, composant){count > 100 ? " ; au-delà de 100, les moins sévères ne sont pas listées" : ""}.</p>}
    </>
  );
}

function Todo({ url, targetLevel, checks }: { url: string; targetLevel: number; checks: Check[] }) {
  const fixes = Object.fromEntries(checks.map((c) => [c.id, c.fix]));
  const items = useQuery({ queryKey: ["roadmap", url], queryFn: () => api<RoadmapItem[]>(`${url}/roadmap`) });
  const [level, setLevel] = useState("all");
  const [copied, setCopied] = useState("");
  if (items.isError) return <QueryError q={items} />;
  if (!items.data) return <Skeleton />;
  if (!items.data.length) return <p className="empty">Rien à faire jusqu'au niveau cible {targetLevel}.</p>;
  const levels = [...new Set(items.data.map((a) => a.level))].sort();
  const shown = items.data.filter((a) => level === "all" || a.level === +level);
  // The plan as a GitLab checklist: pasted into an issue, the team ticks it off there.
  const copy = async () => {
    const md = shown.map((a) => a.steps.map((st) => `- [ ] ${st.action ?? st.message} (${practice(a.activity)}, niveau ${a.level})`).join("\n")).join("\n");
    try { await navigator.clipboard.writeText(md); setCopied("Liste copiée : collez-la dans une issue GitLab."); }
    catch { setCopied("Copie refusée par le navigateur."); }
  };
  return (
    <>
    <div className="todo-tools">
      <StatusFilter label="Niveau" value={level} onChange={setLevel}
        options={[{ value: "all", label: "Tout", count: items.data.length }, ...levels.map((l) => ({ value: String(l), label: `Niveau ${l}`, count: items.data!.filter((a) => a.level === l).length }))]} />
      <button type="button" className="secondary" onClick={copy}>Copier en liste de tâches</button>
      <span className="muted small" role="status">{copied}</span>
    </div>
    <ol className="todo">
      {shown.map((a) => (
        <li key={a.activity}>
          <h2><span title={a.activity}>{practice(a.activity)}</span> <span className="muted small">niveau {a.level}{a.status === "partial" ? " · partielle" : ""}</span></h2>
          {a.blocked_by.length > 0 && <p className="muted small">Prérequis : {a.blocked_by.map(practice).join(", ")}</p>}
          {a.steps.length === 0 && a.blocked_by.length > 0 && <p>Ses preuves sont validées : elle reste partielle tant que {a.blocked_by.length > 1 ? "ces prérequis ne sont pas en place" : "ce prérequis n'est pas en place"}.</p>}
          <ul>
            {a.steps.map((s) => <li key={s.check}>{s.action ?? s.message}<Tier fix={fixes[s.check]} />{s.action && <><br /><span className="muted small">Constat : {s.message}</span></>}<FixGuide fix={fixes[s.check]} about={s.action ?? s.message} /></li>)}
          </ul>
        </li>
      ))}
    </ol>
    </>
  );
}

/** Every branch of the repository with its latest analysis: compare a branch with the reference and analyse it again in one click. */
function Branches({ url, project, busy, onLaunch }: { url: string; project: P; busy: boolean; onLaunch: (branch: string) => void }) {
  const gitlab = useQuery({ queryKey: ["branches", url], queryFn: () => api<Branch[]>(`${url}/branches`), staleTime: 60_000 });
  const scores = useQuery({ queryKey: ["branch-scores", url], queryFn: () => api<BranchScore[]>(`${url}/branch-scores`) });
  const [filter, setFilter] = useState("");
  if (scores.isError) return <QueryError q={scores} />;
  if (!scores.data || gitlab.isLoading) return <Skeleton lines={4} label="Chargement des branches…" />;
  const byName = new Map(scores.data.map((b) => [b.branch, b]));
  const live = gitlab.data ?? [];
  // GitLab's branches first (reference on top), then analysed branches since deleted in GitLab.
  const names = [...live.map((b) => b.name), ...scores.data.map((b) => b.branch).filter((n) => !live.some((b) => b.name === n))];
  const ref = byName.get(project.default_branch ?? "")?.score ?? project.score;
  const shown = names.filter((n) => n.toLowerCase().includes(filter.toLowerCase()));
  return (
    <>
      <p className="panel-intro">Les branches du dépôt et la dernière analyse de chacune ; l'écart se lit par rapport à la branche de référence <code>{project.default_branch}</code>. Les analyses de branche sont gardées le temps réglé par l'administrateur.</p>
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
    </>
  );
}

function History({ url, defaultBranch }: { url: string; defaultBranch: string | null }) {
  const runs = useQuery({ queryKey: ["runs", url], queryFn: () => api<{ items: Run[] }>(`${url}/runs`) });
  if (runs.isError) return <QueryError q={runs} />;
  if (!runs.data) return <Skeleton />;
  if (!runs.data.items.length) return <p className="empty">Aucune analyse pour l'instant.</p>;
  return (
    <>
      <ScoreChart runs={runs.data.items.filter((r) => r.branch === defaultBranch)} />
      <div className="table-scroll">
        <table aria-label="Analyses">
          <thead><tr><th scope="col">Date</th><th scope="col">Déclencheur</th><th scope="col">Branche</th><th scope="col">Statut</th><th scope="col">Score</th></tr></thead>
          <tbody>
            {runs.data.items.map((r) => (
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
    </>
  );
}

/** The GitLab licence a fix needs, said before the guide is opened: Free users see at once what they cannot do. */
function Tier({ fix }: { fix?: Check["fix"] }) {
  return fix?.tier ? <span className="badge tone-warn tier">GitLab {fix.tier}</span> : null;
}

/** The first thing a visitor needs: where the project stands, in one sentence, and the next three things to do. */
function NextSteps({ project, url, activities, checks, onAll }: { project: P; url: string; activities: Activity[]; checks: Check[]; onAll: () => void }) {
  const items = useQuery({ queryKey: ["roadmap", url], queryFn: () => api<RoadmapItem[]>(`${url}/roadmap`) });
  const count = (st: ActivityStatus) => activities.filter((a) => a.level <= project.target_level && project.statuses?.[a.name]?.status === st).length;
  const [done, partial, missing] = (["implemented", "partial", "not_implemented"] as const).map(count);
  const fixes = Object.fromEntries(checks.map((c) => [c.id, c.fix]));
  // Work that can start now first: a step waiting for a missing prerequisite is not where a team starts.
  const next = [...(items.data ?? [])].sort((a, b) => a.blocked_by.length - b.blocked_by.length).slice(0, 3);
  return (
    <section className="next" aria-labelledby="next-title">
      {/* The counts are in the head of the page: here, only what to do. */}
      <div className="next-summary"><h2 id="next-title">Par où commencer</h2></div>
      {items.isLoading && <Skeleton lines={16} label="Chargement du plan…" />}
      {items.isError && <QueryError q={items} />}
      {items.data && (next.length === 0 ? <p className="t-pass"><strong>Niveau cible atteint : rien à faire.</strong></p> : (
        <ol className="next-steps">
          {next.map((a, i) => {
            const step = a.steps[0];
            return (
              <li key={a.activity}>
                <span className="next-what">{step?.action ?? a.activity}</span>
                <span className="muted small"> · <span title={a.activity}>{practice(a.activity)}</span>, niveau {a.level}</span>
                {/* What the score gains: a practice in place counts 1, a partial one already 0.5, over the measured practices. */}
                {done + partial + missing > 0 && (() => {
                  const gain = Math.round((100 * (a.status === "partial" ? 0.5 : 1)) / (done + partial + missing));
                  return <span className="badge tone-pass tier">+{gain} point{gain > 1 ? "s" : ""}</span>;
                })()}
                {step && <Tier fix={fixes[step.check]} />}
                {a.blocked_by.length > 0 && <span className="muted small"> · d'abord : {a.blocked_by.map(practice).join(", ")}</span>}
                {/* The first step comes open: the answer to « where do I start » without one more click. */}
                {step && <FixGuide fix={fixes[step.check]} about={step.action ?? a.activity} open={i === 0} />}
              </li>
            );
          })}
        </ol>
      ))}
      {(items.data?.length ?? 0) > 3 && <button type="button" className="link" onClick={onAll}>Voir tout le plan ({items.data!.length} pratiques)</button>}
    </section>
  );
}
