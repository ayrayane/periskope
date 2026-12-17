// Follow-up sheet of one CVE, from detection to closure: the threat and its score in our environment, the cyber cell's decisions, every
// version where DT finds it with its analysis, the versions already updated, and when each project opened and closed it.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "react-router-dom";
import { Where } from "../components/GroupNav";
import { api, ApiError, CveSheet as Sheet, DtPlace, NvdRecord, safeHref } from "../api";
import { DecisionForm, DecisionsCard, ProjectsCard, ThreatCard, useCveContext } from "../components/CertPanel";
import { treeKind } from "../components/Dtrack";
import { Skeleton } from "../components/status";
import { CveLink, Response, SevTag } from "../components/Vulns";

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
  const c = ctx.data;
  const first = q.data?.places[0];
  const open = q.data?.places.filter((p) => p.status === "open" && p.active && p.tree_active) ?? [];
  // The response that holds in our projects (profile and decision applied), the most urgent first; DT's own data alone otherwise.
  const holds = c?.projects[0]?.response ?? open[0]?.response ?? first?.response;
  const outside = ctx.error instanceof ApiError && ctx.error.status === 404;
  // The most severe in our projects, as the response above: the header names the worst case.
  const worst = c?.projects.map((p) => p.env_severity).sort((a, b) => SEVERITIES.indexOf(a) - SEVERITIES.indexOf(b))[0];
  return (
    <article className="cve-sheet">
      <p className="crumbs"><Link to={`/vulnerabilites?cve=${encodeURIComponent(key)}`}>Vulnérabilités</Link> › Fiche de suivi</p>
      <header className="page-head">
        <h1 tabIndex={-1}>{key}</h1>
        <p className="vuln-meta">{first && <><SevTag s={worst ?? first.severity} /> <Response r={holds} />
          {first.kev && <span className="badge tone-fail kev" title="Au catalogue KEV de la CISA : exploitée dans la nature">Exploitée (KEV)</span>}{first.title && <span>{first.title}</span>}</>}
          <CveLink k={key} /></p>
      </header>
      {q.data?.nvd && <NvdCard r={q.data.nvd} />}
      {c && (
        <div className="vulns-split cert-split">
          <div className="cert-col">
            <ThreatCard c={c} />
            <ProjectsCard c={c} />
            <DecisionsCard c={c} />
          </div>
          {(c.can_decide || c.can_propose.length > 0) && <DecisionForm key={c.key} c={c} />}
        </div>
      )}
      {ctx.isError && <p className="error" role="alert">{(ctx.error as Error).message}</p>}
      {/* Found by GitLab alone: Dependency-Track has no sheet for it, the context above is the whole story. */}
      {q.isError && !outside && !(q.error instanceof ApiError && q.error.status === 404 && c?.projects.length) && <p className="error" role="alert">{(q.error as Error).message}</p>}
      {q.isLoading && <Skeleton lines={8} label="Chargement de la fiche…" />}
      {q.data && (
        <>
          <section className="card" aria-labelledby="places-title">
            <h2 id="places-title">Versions touchées {open.length > 0 ? <span className="badge tone-fail">{open.length} ouverte{open.length > 1 ? "s" : ""} en service</span> : <span className="badge tone-pass">aucune ouverte en service</span>}</h2>
            <p className="card-sub">Chaque version de brique où Dependency-Track trouve la CVE, et la décision prise dans Dependency-Track (fichier VEX du dépôt). La réponse qui s'applique, avec le profil et les décisions, est dans « Dans nos projets ».</p>
            {q.data.places.length === 0 ? <p className="muted">Dependency-Track ne la trouve dans aucune version visible : elle vient de GitLab (voir l'historique).</p> : (
              <table aria-labelledby="places-title" className="vuln-table">
                <thead><tr><th scope="col">Version</th><th scope="col">Brique</th><th scope="col">Composant</th><th scope="col">Corriger</th><th scope="col">État</th><th scope="col">Décision dans Dependency-Track</th></tr></thead>
                <tbody>
                  {q.data.places.map((p, i) => (
                    <tr key={i}>
                      <td>{p.tree}<span className="muted small vuln-title">{treeKind(p.env)}{!p.tree_active || !p.active ? " · ne tourne plus" : ""}</span></td>
                      <td>{p.path ? <Link to={`/p/${p.instance}/${p.path}?vue=vulnerabilites`}>{p.brick}</Link> : p.brick} {p.version}<Where instance={p.instance} path={p.path} /></td>
                      <td className="small">{p.component_name}@{p.component_version}</td>
                      <td className="small">{p.fix === "fixed" ? <>→ <strong>{p.fixed_in}</strong>{p.major && <> <span className="badge tone-warn" title="Change de version majeure : l'API peut changer, à tester avant de livrer">majeure</span></>}</>
                        : p.fix === "no_fix" ? <span className="t-fail">aucun correctif publié</span> : <span className="muted">—</span>}</td>
                      <td><span className={`badge ${STATUS[p.status][1]}`}>{STATUS[p.status][0]}</span>
                        {p.status === "exception" && p.expires_on && <span className="muted small vuln-title">jusqu'au {day(p.expires_on)}</span>}</td>
                      <td className="small">{p.analysis_response && ANSWER[p.analysis_response] ? `${ANSWER[p.analysis_response]}. ` : ""}{p.detail ?? (p.state && p.state !== "NOT_SET" ? p.state.toLowerCase() : "—")}
                        {p.analysed_at && <span className="muted small vuln-title">le {day(p.analysed_at)}</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
          <div className="vulns-split">
            <section className="card" aria-labelledby="fixed-title">
              <h2 id="fixed-title">Versions déjà mises à jour</h2>
              <p className="card-sub">Les mêmes briques, dans une version où la CVE n'est plus : le correctif y est</p>
              {q.data.fixed_in.length === 0 ? <p className="muted">Aucune pour l'instant.</p> : (
                <ul className="plain">{q.data.fixed_in.map((f, i) => <li key={i}><strong>{f.brick} {f.version}</strong> dans {f.tree}<span className="muted small"> · {treeKind(f.env)}{!f.tree_active || !f.active ? ", ne tourne plus" : ""}</span></li>)}</ul>
              )}
            </section>
            <section className="card" aria-labelledby="ledger-title">
              <h2 id="ledger-title">Historique par projet</h2>
              <p className="card-sub">Ouverture, échéance et clôture : une CVE est corrigée quand elle ne reste dans aucune version en service</p>
              {q.data.ledger.length === 0 ? <p className="muted">Pas encore d'historique.</p> : (
                <table aria-labelledby="ledger-title" className="vuln-table">
                  <thead><tr><th scope="col">Projet</th><th scope="col">Ouverte</th><th scope="col">Échéance</th><th scope="col">Fermée</th><th scope="col">Issue GitLab</th></tr></thead>
                  <tbody>
                    {q.data.ledger.map((l, i) => {
                      const late = l.deadline_at && (l.closed_at ?? new Date().toISOString()) > l.deadline_at;
                      return (
                        <tr key={i}>
                          <td><Link to={`/p/${l.instance}/${l.path}?vue=vulnerabilites`}>{l.path}</Link><span className="muted small vuln-title"><Response r={l.response} /></span></td>
                          <td>{day(l.opened_at)}</td>
                          <td>{l.deadline_at ? day(l.deadline_at) : "sans délai"}</td>
                          <td className="age-late">{l.closed_at ? <>{day(l.closed_at)} {late && <span className="badge tone-fail">après l'échéance</span>}</> : late ? <>ouverte <span className="badge tone-fail">hors délai</span></> : "ouverte"}</td>
                          <td><Issue cve={key} instance={l.instance} path={l.path} open={!l.closed_at}
                            made={q.data.issues?.find((x) => x.instance === l.instance && x.path === l.path)} can={!!q.data.issue_instances?.includes(l.instance)} /></td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </section>
          </div>
        </>
      )}
    </article>
  );
}

/** The GitLab issue to fix this CVE in one project: its link once opened, else a button that opens it with the person's own GitLab
 * account (confidential, due at the deadline, naming the version that fixes it). */
function Issue({ cve, instance, path, open, made, can }: { cve: string; instance: string; path: string; open: boolean; made?: { iid: number; url: string }; can: boolean }) {
  const client = useQueryClient();
  const create = useMutation({
    mutationFn: async () => {
      try {
        return await api<{ iid: number; url: string; existing: boolean }>(`/projects/${instance}/${path}/cve/${encodeURIComponent(cve)}/issue`, { method: "POST" });
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 428)) throw e;
        // First action of the session in GitLab: it asks the person to authorise Periskope, then brings them back here.
        const login = await api<{ url: string }>(`/fixit/${encodeURIComponent(instance)}/login`, { method: "POST", body: JSON.stringify({ return_to: location.pathname + location.search }) });
        location.assign(login.url);
        return new Promise<never>(() => {});
      }
    },
    onSuccess: () => client.invalidateQueries({ queryKey: ["cve-sheet", cve] }),
  });
  const done = made ?? create.data;
  if (done) return <a href={safeHref(done.url)} target="_blank" rel="noreferrer">#{done.iid}<span className="sr-only"> (nouvel onglet)</span> ↗</a>;
  if (!open || !can) return <span className="muted">—</span>;
  return (
    <>
      <button type="button" className="secondary" onClick={() => create.mutate()} disabled={create.isPending}>{create.isPending ? "Création…" : "Créer l'issue"}</button>
      {create.isError && <span className="error small vuln-title" role="alert">{(create.error as Error).message}</span>}
    </>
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
