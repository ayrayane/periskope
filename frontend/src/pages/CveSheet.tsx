// Follow-up sheet of one CVE: how to fix it first, where it is and until when, then the threat and its scores, the cyber cell's
// decisions, and when each project opened and closed it.
import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { Where } from "../components/GroupNav";
import { api, ApiError, CveContext, CveSheet as Sheet, DtPlace, DtQuickWin, NvdRecord, safeHref } from "../api";
import { DecisionForm, DecisionsCard, ProjectsCard, ThreatCard, useCveContext } from "../components/CertPanel";
import { DtNotice, treeKind } from "../components/Dtrack";
import { Help } from "../components/Help";
import { NotFound, QueryError, Skeleton } from "../components/status";
import { held, Issue, UpdatesTable, useUpdates } from "../components/Updates";
import { CveLink, Due, ONE, Response, SevTag, Severity } from "../components/Vulns";

const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"];
const day = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString("fr-FR") : "—");
const STATUS: Record<DtPlace["status"], [string, string]> = {
  open: ["Ouverte", "tone-fail"], exception: ["Exception", "tone-warn"], not_concerned: ["Non concernée", "tone-pass"], resolved: ["Résolue", "tone-pass"],
};
// DT's vendor response: the patch on its way, as the referent recorded it.
const ANSWER: Record<string, string> = { UPDATE: "mise à jour", ROLLBACK: "retour arrière", WORKAROUND_AVAILABLE: "contournement", WILL_NOT_FIX: "ne sera pas corrigée", CAN_NOT_FIX: "ne peut pas être corrigée" };

export default function CveSheet() {
  const { key = "" } = useParams();
  const q = useQuery({ queryKey: ["cve-sheet", key], queryFn: () => api<Sheet>(`/dt/cve/${encodeURIComponent(key)}`) });
  const ctx = useCveContext(key);
  // Each update removes every known CVE of its component, this one among them: the version to aim for, once.
  const wins = useUpdates(new URLSearchParams({ key }));
  const others = new Set(wins.data?.flatMap((w) => w.keys.filter((k) => k.gone && k.key !== key).map((k) => k.key))).size;
  const c = ctx.data;
  const first = q.data?.places[0];
  // What still runs, one line per brick and component whatever the number of delivered versions that hold it; the rest folds away.
  const runs = (p: DtPlace) => p.active && p.tree_active;
  const live = grouped(q.data?.places.filter(runs) ?? []), gone = grouped(q.data?.places.filter((p) => !runs(p)) ?? []);
  const open = q.data?.places.filter((p) => p.status === "open" && runs(p)) ?? [];
  // The response that holds in our projects (profile and decision applied), the most urgent first; DT's own data alone otherwise. Open
  // nowhere that runs: nothing is urgent any more.
  const holds = c?.projects[0]?.response ?? open[0]?.response;
  const outside = ctx.error instanceof ApiError && ctx.error.status === 404;
  const unknown = q.error instanceof ApiError && q.error.status === 404;
  // The most severe in our projects, as the response above: the header names the worst case.
  const worst = c?.projects.map((p) => p.env_severity).sort((a, b) => SEVERITIES.indexOf(a) - SEVERITIES.indexOf(b))[0];
  // Known of nobody: no project, no source, no catalogue. A page of dashes would say the opposite.
  if (unknown && (outside || (c && !c.projects.length && !c.decisions.length && !c.sources.length && !c.facts.kev && !c.facts.certfr && c.facts.epss == null)))
    return <NotFound why={`${key} n'est connue ni de vos projets, ni de Dependency-Track, ni des catalogues suivis. Vérifiez l'identifiant.`} />;
  return (
    <article className="cve-sheet">
      <Hero cveKey={key} sheet={q.data} c={c} wins={wins.data} holds={holds} worst={worst ?? first?.severity} open={open.length} />
      <DtNotice />
      {wins.isError && <QueryError q={wins} />}
      {!!wins.data?.length && (
        <section className="card" aria-labelledby="fix-title">
          <h2 id="fix-title">Corriger</h2>
          {others > 0 && <p className="card-sub">{wins.data.length > 1 ? "Ces mises à jour retirent" : "Cette mise à jour retire"} aussi {others} autre{others > 1 ? "s" : ""} CVE.</p>}
          <UpdatesTable list={wins.data} open label={`Mises à jour qui corrigent ${key}`} />
        </section>
      )}
      {!!c?.projects.length && wins.data?.length === 0 && !/^(CVE|GHSA)-/.test(key) && (
        <section className="card" aria-labelledby="fix-title">
          <h2 id="fix-title">Corriger</h2>
          <p>Cette faille est dans le code du projet, pas dans une dépendance. Le rapport de vulnérabilités de GitLab donne le fichier et la ligne : corrigez-les dans une merge request.</p>
          <p>Un mot de passe ou un jeton se révoque d'abord : retiré du code, il reste lisible dans l'historique Git.</p>
        </section>
      )}
      {c && <ProjectsCard c={c} />}
      {ctx.isError && <QueryError q={ctx} />}
      {/* Found by GitLab alone: Dependency-Track has no sheet for it, the context above is the whole story. */}
      {q.isError && !outside && !(unknown && c?.projects.length) && <QueryError q={q} />}
      {q.isLoading && <Skeleton lines={8} label="Chargement de la fiche…" />}
      {q.data && q.data.places.length > 0 && (
        <section className="card" aria-labelledby="places-title">
          <h2 id="places-title">Où elle tourne {open.length > 0 ? <span className="badge tone-fail">{open.length} version{open.length > 1 ? "s" : ""} ouverte{open.length > 1 ? "s" : ""}</span> : <span className="badge tone-pass">aucune ouverte en service</span>}</h2>
          <p className="card-sub">Une ligne par brique <Help term="brique" label="une brique" /> et par composant, avec la décision prise dans Dependency-Track.</p>
          {live.length > 0 ? <Places rows={live} label="Versions en service" /> : <p className="muted">Dans aucune version en service.</p>}
          {gone.length > 0 && <details className="more"><summary>{gone.length} ligne{gone.length > 1 ? "s" : ""} dans des versions qui ne tournent plus</summary><Places rows={gone} label="Versions qui ne tournent plus" /></details>}
          {q.data.fixed_in.length > 0 && <>
            <h3 className="vulns-sub">Versions déjà mises à jour</h3>
            <ul className="plain small">{q.data.fixed_in.map((f, i) => <li key={i}><strong>{f.brick} {f.version}</strong> dans {f.tree}<span className="muted"> · {treeKind(f.env)}{!f.tree_active || !f.active ? ", ne tourne plus" : ""}</span></li>)}</ul>
          </>}
        </section>
      )}
      {(q.data?.nvd || c) && <div className="vulns-split">
        {q.data?.nvd && <NvdCard r={q.data.nvd} />}
        {c && <ThreatCard c={c} />}
      </div>}
      {c && <DecisionsCard c={c} />}
      {/* A decision is about a project: without one open, the API refuses it. Folded: the cell opens it, a developer reads past it. */}
      {c && (c.can_decide || c.can_propose.length > 0) && c.projects.length > 0 && <DecisionForm key={c.key} c={c} />}
      {q.data && q.data.ledger.length > 0 && <Ledger cve={key} sheet={q.data} alone={!wins.data?.length} />}
    </article>
  );
}

type Place = DtPlace & { trees: string[] };
/** The same brick, version and component in several delivered versions: one line that names them all. */
function grouped(places: DtPlace[]): Place[] {
  const out = new Map<string, Place>();
  for (const p of places) {
    const k = [p.instance, p.path, p.brick, p.version, p.component_name, p.component_version, p.status].join("|"), known = out.get(k);
    if (known) known.trees.push(p.tree); else out.set(k, { ...p, trees: [p.tree] });
  }
  return [...out.values()];
}

function Places({ rows, label }: { rows: Place[]; label: string }) {
  return (
    <table aria-label={label} className="vuln-table">
      <thead><tr><th scope="col">Brique</th><th scope="col">Versions livrées</th><th scope="col">Composant</th><th scope="col">État</th><th scope="col">Décision dans Dependency-Track</th></tr></thead>
      <tbody>
        {rows.map((p, i) => (
          <tr key={i}>
            <td>{p.path ? <Link to={`/p/${p.instance}/${p.path}?vue=vulnerabilites`}>{p.brick}</Link> : p.brick} {p.version}<Where instance={p.instance} path={p.path} /></td>
            <td className="small">{p.trees.join(", ")}</td>
            <td className="small">{p.component_name} {p.component_version}</td>
            {/* Open in a version that no longer runs: not the red of a live exposure. */}
            <td>{p.status === "open" && (!p.active || !p.tree_active) ? <span className="badge tone-not_applicable">Ouverte, hors service</span> : <span className={`badge ${STATUS[p.status][1]}`}>{STATUS[p.status][0]}</span>}
              {p.status === "exception" && p.expires_on && <span className="muted small vuln-title">jusqu'au {day(p.expires_on)}</span>}</td>
            <td className="small">{p.analysis_response && ANSWER[p.analysis_response] ? `${ANSWER[p.analysis_response]}. ` : ""}{p.detail ?? (p.state && p.state !== "NOT_SET" ? p.state.toLowerCase() : "—")}
              {p.analysed_at && <span className="muted small vuln-title">le {day(p.analysed_at)}</span>}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** When each project opened and closed it. `alone`: no update is known above, so the issue is opened from here. */
function Ledger({ cve, sheet, alone }: { cve: string; sheet: Sheet; alone: boolean }) {
  return (
    <section className="card" aria-labelledby="ledger-title">
      <h2 id="ledger-title">Historique par projet</h2>
      <p className="card-sub">Corrigée = dans aucune version en service.</p>
      <table aria-labelledby="ledger-title" className="vuln-table">
        <thead><tr><th scope="col">Projet</th><th scope="col">Ouverte</th><th scope="col">Échéance</th><th scope="col">Fermée</th><th scope="col">Issue GitLab</th></tr></thead>
        <tbody>
          {sheet.ledger.map((l, i) => {
            const late = l.deadline_at && (l.closed_at ?? new Date().toISOString()) > l.deadline_at;
            const made = sheet.issues?.find((x) => x.instance === l.instance && x.path === l.path);
            return (
              <tr key={i}>
                <td><Link to={`/p/${l.instance}/${l.path}?vue=vulnerabilites`}>{l.path}</Link><span className="muted small vuln-title"><Response r={l.response} /></span></td>
                <td>{day(l.opened_at)}</td>
                <td>{l.deadline_at ? day(l.deadline_at) : "sans délai"}</td>
                <td className="age-late">{l.closed_at ? <>{day(l.closed_at)} {l.fixed === false ? <span className="badge tone-muted" title="Risque accepté ou CVE déclarée non concernée : la version qui tourne la porte encore">écartée</span> : late && <span className="badge tone-fail">après l'échéance</span>}</> : late ? <>ouverte <span className="badge tone-fail">hors délai</span></> : "ouverte"}</td>
                <td>{made || (alone && !l.closed_at && sheet.issue_instances?.includes(l.instance)) ? <Issue cve={cve} instance={l.instance} path={l.path} made={made} can /> : <span className="muted">—</span>}{made && held(made) && <span className="muted small"> {held(made)}</span>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

/** The NVD record as Dependency-Track mirrors it: what the CVE is, without leaving Periskope nor needing Internet. */
function NvdCard({ r }: { r: NvdRecord }) {
  return (
    <section className="card nvd-card" aria-labelledby="nvd-title">
      <h2 id="nvd-title">Fiche NVD</h2>
      <p className="card-sub">Copie de la NVD tenue par Dependency-Track{r.published ? ` · publiée le ${day(r.published)}` : ""}{r.updated ? ` · modifiée le ${day(r.updated)}` : ""}</p>
      {r.description ? <p className="nvd-text">{r.description}</p> : <p className="muted">Pas encore de description à la NVD.</p>}
      {r.cwes.length > 0 && <p className="small"><strong>Faiblesse :</strong> {r.cwes.map((c) => c.name ? `${c.id} · ${c.name}` : c.id).join(" ; ")}</p>}
      {r.references.length > 0 && (
        <details className="nvd-refs">
          <summary>Références ({r.references.length})</summary>
          <ul>{r.references.map((u) => <li key={u}><a href={safeHref(u)} target="_blank" rel="noreferrer">{u}<span className="sr-only"> (nouvel onglet)</span></a></li>)}</ul>
        </details>
      )}
    </section>
  );
}

/** What a reader needs before scrolling: which flaw, how urgent here, how much of what runs carries it, by when, and the update that fixes it. */
function Hero({ cveKey, sheet, c, wins, holds, worst, open }: { cveKey: string; sheet?: Sheet; c?: CveContext; wins?: DtQuickWin[]; holds?: string | null; worst?: string; open: number }) {
  const first = sheet?.places[0];
  // Not the NVD's first sentence: the NVD card right below gives it in full.
  const title = first?.title ?? c?.facts.certfr_title ?? null;
  // The earliest deadline among the projects still open: the date the whole sheet works towards.
  const deadline = (c?.projects.map((p) => p.deadline_at) ?? sheet?.ledger.filter((l) => !l.closed_at).map((l) => l.deadline_at) ?? [])
    .filter((d): d is string => !!d).sort()[0];
  const project = (l: Sheet["ledger"][number]) => `${l.instance}/${l.path}`;
  const still = new Set(sheet?.ledger.filter((l) => !l.closed_at).map(project)), projects = c?.projects.length ?? still.size;
  // How far the correction has gone: the projects that had it and no longer do.
  const done = new Set(sheet?.ledger.filter((l) => l.closed_at && l.fixed !== false && !still.has(project(l))).map(project)).size, all = projects + done;
  const targets = wins?.filter((w) => w.target).map((w) => `${w.component.split(":").at(-1)} → ${w.target}`) ?? [];
  const noFix = wins?.some((w) => !w.target && w.no_fix > 0);
  return (
    <header className="cve-hero banner">
      <div className="cve-hero-main">
        <nav className="crumbs" aria-label="Fil d'Ariane"><Link to={`/vulnerabilites?cve=${encodeURIComponent(cveKey)}`}>Vulnérabilités</Link></nav>
        <h1 tabIndex={-1}>{cveKey}</h1>
        {title && <p className="cve-hero-title">{title}</p>}
        <p className="vuln-meta">{worst && <SevTag s={worst as Severity} />}{worst && c?.projects.length ? <span className="muted small"> dans notre contexte{first && first.severity !== worst ? `, ${ONE[first.severity].toLowerCase()} à l'origine` : ""}</span> : null} <Response r={holds} />
          {(c?.facts.kev || first?.kev) && <span className="badge tone-fail kev" title="Au catalogue KEV de la CISA : exploitée dans la nature">Exploitée (KEV)</span>}
          {c?.facts.certfr && <span className="badge tone-fail">Alerte CERT-FR</span>}
          <CveLink k={cveKey} /></p>
      </div>
      <dl className="cve-hero-facts">
        {/* No place at all is not « none open »: Dependency-Track holds no version with this CVE, or was not read. */}
        <div><dt>En service</dt><dd className={!sheet?.places.length ? "muted" : open ? "t-fail" : "t-pass"}>{!sheet ? "—" : !sheet.places.length ? "inconnue de Dependency-Track"
          : open ? `${open} version${open > 1 ? "s" : ""} ouverte${open > 1 ? "s" : ""}` : "aucune ouverte"}</dd></div>
        <div><dt>Projets touchés</dt><dd>{all ? <>{projects}{done > 0 && <span className="small"> encore, {done} corrigé{done > 1 ? "s" : ""} sur {all}</span>}</> : "—"}
          {done > 0 && <span className="gap-bar cve-progress" role="img" aria-label={`${Math.round((100 * done) / all)} % des projets corrigés`}><span style={{ width: `${(100 * done) / all}%` }} /></span>}</dd></div>
        <div><dt>Échéance</dt><dd>{deadline ? <Due at={Date.parse(deadline)} /> : c || sheet ? "aucune" : "—"}</dd></div>
        <div><dt>Corriger</dt><dd>{targets.length === 1 ? targets[0] : targets.length ? `${targets.length} mises à jour` : !wins ? "—" : sheet?.places.length && !open ? "rien à corriger" : noFix ? "aucun correctif publié" : wins.some((w) => w.recipe) ? "image à reconstruire" : cveKey.startsWith("CVE-") ? "version corrigée inconnue" : "dans le code du projet"}
          {wins?.some((w) => w.major) && <> <span className="badge tone-warn" title="Change de version majeure : l'API peut changer, à tester avant de livrer">majeure</span></>}</dd></div>
      </dl>
    </header>
  );
}
