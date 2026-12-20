// Administration: instances and their collectors, the queue, hot settings, excluded projects and the audit log.
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError, type Check, meQuery, projectUrl } from "../api";
import { practice } from "../labels";
import { QueryError, TRIGGER, useUnsaved, when } from "../components/status";
import Select from "../components/Select";

interface Overview {
  instances: { slug: string; name: string; url: string; enterprise: boolean; space_dormant: boolean; last_sync_at: string | null; tracked: number;
    excluded: number; oldest_overdue: string | null; queued: number; collector: { j_complete?: number; j_failed?: number; j_ongoing?: number } | null;
    token: Token; sonar_token: Token | null }[];
  runs_24h: { status: string; trigger: string; n: number; reused: number; calls: number }[];
  active: { id: number; branch: string; trigger: string; requested_by: string | null; status: string; created_at: string; instance: string; path: string }[];
  failures_24h: { error: string; n: number }[];
  // Tonight's failed analyses (instance:path): queued again an hour after they failed, given up after `tries` attempts.
  nightly?: { tries: number; retrying: string[]; given_up: string[] };
  // The scheduler's own keys as it last tried them (null: never yet), and whether it runs.
  sources?: { checked_at: string; sources: Source[] } | null;
  scheduler?: boolean;
}
// The workspaces a key serves (a Dependency-Track, Harbor or Nexus may serve several); none: the tenant's (Argo CD).
interface Source { source: keyof typeof SOURCE; host: string; state: State; workspaces?: string[]; secret?: string }
type State = "ok" | "refused" | "unknown" | "missing";
interface Token { state: Exclude<State, "missing">; checked_at: string | null }
const TOKEN: Record<State, [string, string]> = { ok: ["accepté", "tone-pass"], refused: ["refusé", "tone-fail"], unknown: ["non vérifié", "tone-muted"],
  missing: ["sans identifiant", "tone-fail"] };
// Read by the scheduler, from these secrets of periskope-deploy: what to renew when a source refuses its key.
const SOURCE = {
  "dependency-track": ["Dependency-Track", "la clé apiKey du secret periskope-dtrack"],
  argocd: ["Argo CD", "le jeton du secret periskope-argocd"],
  harbor: ["Harbor", "l'identifiant de cet hôte dans le secret periskope-registries"],
  nexus: ["Nexus", "l'identifiant de cet hôte dans le secret periskope-registries"],
} as const;
const SCHEDULER = "scheduler";

/** A token's state as its source answered the collector: accepted, refused, or not checked (source down, collector not started). */
function TokenState({ source, t }: { source: string; t: Token }) {
  return <span className={`badge ${TOKEN[t.state][1]}`} title={t.checked_at ? `vérifié ${when(t.checked_at)}` : "jamais vérifié"}>{source} : {TOKEN[t.state][0]}</span>;
}
type Instance = Overview["instances"][number];
// A source that did not answer says nothing of its key: it is the address or the service to look at.
const sourceState = (x: Source): [string, string] => (x.state === "unknown" ? ["ne répond pas", "tone-warn"] : TOKEN[x.state]);

/** A workspace's services in one place: its GitLab and SonarQube (the collector's tokens), its Dependency-Track, Harbor and Nexus (the
 *  scheduler's keys). A workspace without SonarQube or Dependency-Track says so: its checks of that tool stay unknown. */
function Services({ i, sources }: { i: Instance; sources: Source[] | null }) {
  const mine = (sources ?? []).filter((x) => x.workspaces?.includes(i.slug));
  // Never checked, or checked by a scheduler older than the workspaces: unknown, not « non relié ».
  const known = sources !== null && sources.every((x) => x.workspaces);
  const missing = (label: string) => <span className="badge tone-muted" title="Aucun service de ce type pour ce workspace (periskope-deploy)">{label} : non relié</span>;
  return (
    <ul className="services">
      <li><TokenState source="GitLab" t={i.token} /></li>
      <li>{i.sonar_token ? <TokenState source="SonarQube" t={i.sonar_token} /> : missing("SonarQube")}</li>
      {known && !mine.some((x) => x.source === "dependency-track") && <li>{missing("Dependency-Track")}</li>}
      {mine.map((x) => <li key={`${x.source}/${x.host}`}><span className={`badge ${sourceState(x)[1]}`} title={x.host}>{SOURCE[x.source]?.[0] ?? x.source} : {sourceState(x)[0]}</span></li>)}
      {([["GitLab", i.token], ["SonarQube", i.sonar_token]] as const).filter(([, t]) => t?.state === "refused").map(([source]) =>
        <li key={`todo-${source}`} className="small">Renouveler le secret <code>{SECRET(i.slug)[source]}</code> (periskope-deploy)</li>)}
    </ul>
  );
}
// The secret each collector reads its token from (periskope-deploy): what to renew when the source refuses it.
const SECRET = (slug: string) => ({ GitLab: `gitlab-token-${slug}`, SonarQube: `sonar-token-${slug}` });

/** What the collector answered: each token's state, and what to do when one is refused or could not be tried. */
function TokenAnswer({ i }: { i: Instance }) {
  const tokens = [["GitLab", i.token], ...(i.sonar_token ? [["SonarQube", i.sonar_token]] : [])] as ["GitLab" | "SonarQube", Token][];
  const refused = tokens.filter(([, t]) => t.state === "refused");
  return <span className={refused.length ? "error" : "muted"}>
    Jetons de {i.name} vérifiés : {tokens.map(([source, t]) => `${source} ${TOKEN[t.state][0]}`).join(", ")}.
    {refused.map(([source]) => ` Renouvelez le secret ${SECRET(i.slug)[source]} dans periskope-deploy.`).join("")}
    {tokens.some(([, t]) => t.state === "unknown") && " Une source n'a pas répondu : réessayez dans quelques minutes."}
  </span>;
}
interface SettingsBody { values: Record<string, string | number>; changed: Record<string, { updated_by: string; updated_at: string }> }
const STATUS: Record<string, string> = { queued: "en file", running: "en cours", succeeded: "réussies", failed: "en échec", cancelled: "annulées" };

export default function Admin() {
  const client = useQueryClient();
  const me = useQuery(meQuery);
  // A token check asked, of an instance's collector or of the scheduler: answered once the check time moved; past its delay, not answering.
  const [checking, setChecking] = useState<{ what: string; since: string | null; at: number } | null>(null);
  const stamp = (o: Overview | undefined, what: string) =>
    (what === SCHEDULER ? o?.sources?.checked_at : o?.instances.find((x) => x.slug === what)?.token.checked_at) ?? null;
  // Timed on the last read, not the clock: each read redraws the page, an unchanged answer included.
  const answer = (o: Overview | undefined, read: number) => {
    if (!checking || !o) return null;
    if (stamp(o, checking.what) !== checking.since) return "answered";
    const runs = checking.what === SCHEDULER ? o.scheduler : o.instances.find((x) => x.slug === checking.what)?.collector;
    return !runs ? "absent" : read - checking.at > (checking.what === SCHEDULER ? 60_000 : 30_000) ? "late" : "waiting";
  };
  const overview = useQuery({ queryKey: ["admin-overview"], queryFn: () => api<Overview>("/admin/overview"),
    refetchInterval: (q) => (answer(q.state.data, q.state.dataUpdatedAt) === "waiting" ? 1_000 : 10_000) });
  const tokens = useMutation({
    mutationFn: (what: string) => api(what === SCHEDULER ? "/admin/sources/check" : `/admin/instances/${what}/tokens`, { method: "POST" }),
    onMutate: (what) => setChecking({ what, since: stamp(overview.data, what), at: Date.now() }),
    onSuccess: () => { client.invalidateQueries({ queryKey: ["admin-overview"] }); client.invalidateQueries({ queryKey: ["admin-audit"] }); },
    onError: () => setChecking(null),
  });
  const sync = useMutation({ mutationFn: (slug: string) => api(`/admin/instances/${slug}/sync`, { method: "POST" }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["admin-audit"] }) });
  const analyseAll = useMutation({
    mutationFn: (slug: string) => api<{ queued: number; projects: number }>(`/admin/instances/${slug}/analyse`, { method: "POST" }),
    onSuccess: () => { client.invalidateQueries({ queryKey: ["admin-overview"] }); client.invalidateQueries({ queryKey: ["admin-audit"] }); },
  });
  const cancel = useMutation({
    mutationFn: (id: number) => api(`/runs/${id}`, { method: "DELETE" }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["admin-overview"] }),
  });
  // The API answers a non-admin exactly like a missing route: say what it means here rather than « Not Found ».
  // An outage later on keeps the page, and the settings being typed: it is said at the top.
  if (overview.isError && !overview.data) return <header className="page-head banner"><h1 tabIndex={-1}>Administration</h1>{(overview.error as ApiError).status === 404 && !me.data?.admin
    ? <p className="muted">Cet espace est réservé aux administrateurs de Periskope. <Link to="/">Revenir au tableau de bord</Link></p>
    : <QueryError q={overview} />}</header>;
  if (!overview.data) return <p className="page-status" role="status">Chargement…</p>;
  const o = overview.data;
  const checked = answer(o, overview.dataUpdatedAt);
  const asked = o.instances.find((i) => i.slug === checking?.what);
  const name = asked?.name;
  const busy = (what: string) => checking?.what === what && checked === "waiting";

  return (
    <section aria-labelledby="admin-title" className="admin">
      <header className="page-head banner">
      <h1 id="admin-title" tabIndex={-1}>Administration</h1>
      <p className="muted">Les workspaces, leurs services (GitLab, SonarQube, Dependency-Track, Harbor, Nexus), leurs quotas et le déploiement se règlent dans <code>periskope-deploy</code>, par merge request. Ici : l'état du service et les réglages à chaud.</p>
      </header>

      {overview.isError && <QueryError q={overview} />}
      {o.scheduler === false && <p className="notice"><strong>Le scheduler ne tourne pas.</strong> Ni revue nocturne, ni synchronisation, ni vérification des clés avant son redémarrage : voir le déploiement <code>periskope-scheduler</code>.</p>}
      {o.instances.filter((i) => !i.collector).map((i) => <p key={i.slug} className="notice"><strong>Aucun collecteur ne répond pour {i.name}.</strong> Ses analyses restent en file : voir le déploiement <code>periskope-collector-{i.slug}</code>.</p>)}

      <section className="group" aria-labelledby="a-instances">
        <h2 id="a-instances">Workspaces</h2>
        <div className="table-scroll"><table aria-labelledby="a-instances">
          <thead><tr><th scope="col">Workspace</th><th scope="col">Projets</th><th scope="col">Synchronisation</th><th scope="col">File</th><th scope="col">Collecteur</th><th scope="col">Services connectés</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {o.instances.map((i) => (
              <tr key={i.slug}>
                <td><strong>{i.name}</strong><br /><span className="muted small">{i.slug} · {i.enterprise ? "Ultimate" : "CE"}{i.space_dormant ? " · projets dormants espacés" : ""}</span></td>
                <td>{i.tracked} suivis<br /><span className="muted small">{i.excluded} exclus</span></td>
                <td>{when(i.last_sync_at)}{i.oldest_overdue && <><br /><span className="error small">en retard depuis {when(i.oldest_overdue)}</span></>}</td>
                <td>{i.queued}</td>
                <td>{i.collector ? <span className="badge tone-pass">actif · {i.collector.j_ongoing ?? 0} en cours</span> : <span className="badge tone-fail">aucun collecteur</span>}</td>
                <td><Services i={i} sources={o.sources?.sources ?? null} />
                  <span className="muted small">{i.token.checked_at ? `jetons vérifiés ${when(i.token.checked_at)}` : "jetons jamais vérifiés"}</span></td>
                <td><div className="row-actions">
                  <button type="button" className="secondary" disabled={sync.isPending} aria-label={`Synchroniser ${i.name}`} onClick={() => sync.mutate(i.slug)}>Synchroniser</button>
                  <button type="button" className="secondary" disabled={busy(i.slug)} aria-label={`Vérifier les jetons de ${i.name}`}
                    onClick={() => tokens.mutate(i.slug)}>{busy(i.slug) ? "Vérification…" : "Vérifier les jetons"}</button>
                  <button type="button" className="secondary" disabled={analyseAll.isPending} aria-label={`Analyser tout : ${i.name}`}
                    onClick={() => confirm(`Analyser maintenant les ${i.tracked} projets suivis de ${i.name} ? Les analyses passent en file, au rythme du collecteur.${i.collector ? ""
                      : "\n\nAucun collecteur ne tourne pour ce workspace : rien ne sera analysé avant qu'il redémarre."}`) && analyseAll.mutate(i.slug)}>Analyser tout</button>
                </div></td>
              </tr>
            ))}
          </tbody>
        </table></div>
        <p className="small" role="status">
          {sync.isSuccess && <span className="muted">Synchronisation de {o.instances.find((i) => i.slug === sync.variables)?.name} demandée.</span>}
          {sync.isError && <span className="error">{(sync.error as Error).message}</span>}
          {asked && checked === "waiting" && <span className="muted"> Vérification des jetons de {name} auprès des sources…</span>}
          {asked && checked === "absent" && <span className="error"> Aucun collecteur ne tourne pour {name} : les jetons seront vérifiés à son redémarrage.</span>}
          {asked && checked === "late" && <span className="error"> Le collecteur de {name} n'a pas répondu en 30 s : ses journaux disent pourquoi (jeton illisible, source injoignable).</span>}
          {asked && checked === "answered" && <> <TokenAnswer i={asked} /></>}
          {asked && tokens.isError && <span className="error"> {(tokens.error as Error).message}</span>}
          {analyseAll.isSuccess && (() => {
            const i = o.instances.find((x) => x.slug === analyseAll.variables);
            return <span className={i?.collector ? "muted" : "error"}> {analyseAll.data.queued
              ? `${analyseAll.data.queued} analyses de ${i?.name} mises en file.`
              : `Les analyses de ${i?.name} sont déjà en file : rien d'ajouté.`}
              {!i?.collector && " Aucun collecteur ne tourne pour ce workspace : rien ne sera analysé avant qu'il redémarre."}</span>;
          })()}
          {analyseAll.isError && <span className="error">{(analyseAll.error as Error).message}</span>}
        </p>
      </section>

      <section className="group" aria-labelledby="a-sources">
        <h2 id="a-sources">Clés du scheduler</h2>
        <p className="muted small">Dependency-Track, Harbor et Nexus de chaque workspace, et Argo CD : le scheduler les essaie chaque heure, d'un appel en lecture.{" "}
          {o.sources ? `Dernière vérification ${when(o.sources.checked_at)}.` : "Jamais vérifiées."}</p>
        {o.sources && (!o.sources.sources.length ? <p className="muted">Aucune de ces sources n'est configurée.</p> : (
          <div className="table-scroll"><table aria-labelledby="a-sources">
            <thead><tr><th scope="col">Source</th><th scope="col">Hôte</th><th scope="col">Workspaces</th><th scope="col">Clé</th><th scope="col">À faire</th></tr></thead>
            <tbody>{o.sources.sources.map((x) => (
              <tr key={`${x.source}/${x.host}`}>
                <td>{SOURCE[x.source]?.[0] ?? x.source}</td><td><code>{x.host}</code></td>
                <td className="small">{!x.workspaces ? "—" : x.workspaces.length ? x.workspaces.map((s) => o.instances.find((i) => i.slug === s)?.name ?? s).join(", ") : "tout le tenant"}</td>
                <td><span className={`badge ${sourceState(x)[1]}`}>{sourceState(x)[0]}</span></td>
                <td className="small">{x.state === "refused" ? `Renouveler ${x.secret ? `la clé apiKey du secret ${x.secret}` : SOURCE[x.source]?.[1]}.`
                  : x.state === "missing" ? (x.source === "harbor" || x.source === "nexus"
                    ? `Ajouter ${SOURCE[x.source][1]} : sans lui, l'accès anonyme ne prouve rien.` : `Monter ${x.secret ? `la clé apiKey du secret ${x.secret}` : SOURCE[x.source]?.[1]}.`)
                  : x.state === "unknown" ? <>Vérifier que le service tourne et que l'adresse <code>{x.host}</code> est la bonne (periskope-deploy). Sa clé n'est pas en cause.</> : <span className="muted">Rien.</span>}</td>
              </tr>
            ))}</tbody>
          </table></div>
        ))}
        <div className="row-actions sources-actions"><button type="button" className="secondary" disabled={busy(SCHEDULER)} onClick={() => tokens.mutate(SCHEDULER)}>
          {busy(SCHEDULER) ? "Vérification…" : "Vérifier les clés"}</button>
        <p className="small" role="status">
          {checking?.what === SCHEDULER && <>
            {checked === "waiting" && <span className="muted"> Le scheduler essaie ses clés (sous 20 s)…</span>}
            {checked === "absent" && <span className="error"> Le scheduler ne tourne pas : rien ne sera vérifié avant qu'il redémarre.</span>}
            {checked === "late" && <span className="error"> Le scheduler n'a pas répondu en 60 s : ses journaux disent pourquoi.</span>}
            {checked === "answered" && (() => {
              const all = o.sources?.sources ?? [], down = all.filter((x) => x.state === "unknown").length, bad = all.filter((x) => x.state === "refused" || x.state === "missing").length;
              const said = [bad && `${bad} clé${bad > 1 ? "s" : ""} à reprendre`, down && `${down} service${down > 1 ? "s ne répondent" : " ne répond"} pas`].filter(Boolean);
              return <span className={said.length ? "error" : "muted"}> {said.length ? `${said.join(", ")} : voir le tableau.` : "Toutes les clés sont acceptées."}</span>;
            })()}
            {tokens.isError && <span className="error"> {(tokens.error as Error).message}</span>}
          </>}
        </p></div>
      </section>

      <div className="admin-grid">
        <section className="group" aria-labelledby="a-runs">
          <h2 id="a-runs">Analyses des dernières 24 h</h2>
          {!o.runs_24h.length ? <p className="muted">Aucune analyse.</p> : (
            <table aria-labelledby="a-runs">
              <thead><tr><th scope="col">Statut</th><th scope="col">Déclencheur</th><th scope="col">Nombre</th><th scope="col">Réutilisées</th><th scope="col">Appels GitLab</th></tr></thead>
              <tbody>{o.runs_24h.map((r) => <tr key={r.status + r.trigger}><td>{STATUS[r.status] ?? r.status}</td><td>{TRIGGER[r.trigger] ?? r.trigger}</td><td>{r.n}</td><td>{r.reused}</td><td>{r.calls}</td></tr>)}</tbody>
            </table>
          )}
          {!!(o.nightly?.retrying.length || o.nightly?.given_up.length) && (
            <p>Tournée de la nuit : {o.nightly.retrying.length} analyse(s) en échec seront relancées (une heure après l'échec, {o.nightly.tries} tentatives au plus)
              {!!o.nightly.given_up.length && <>, <span className="error">{o.nightly.given_up.length} restent en échec après {o.nightly.tries} tentatives : {o.nightly.given_up.join(", ")}</span></>}.</p>
          )}
          {!!o.failures_24h.length && (
            <>
              <h3>Causes d'échec</h3>
              <ul>{o.failures_24h.map((f) => <li key={f.error}>{f.error} <span className="muted">({f.n})</span></li>)}</ul>
            </>
          )}
        </section>
        <section className="group" aria-labelledby="a-queue">
          <h2 id="a-queue">En file et en cours</h2>
          {!o.active.length ? <p className="muted">Rien en attente.</p> : (
            <table aria-labelledby="a-queue">
              <thead><tr><th scope="col">Projet</th><th scope="col">Branche</th><th scope="col">Depuis</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {o.active.map((r) => (
                  <tr key={r.id}>
                    <td><Link to={`/r/${r.id}`}>{r.path}</Link><br /><span className="muted small">{STATUS[r.status]} · {TRIGGER[r.trigger] ?? r.trigger}{r.requested_by ? ` · ${r.requested_by}` : ""}</span></td>
                    <td><code>{r.branch}</code></td>
                    <td>{when(r.created_at)}</td>
                    <td><button type="button" className="secondary" aria-label={`Arrêter l'analyse de ${r.path}`}
                      onClick={() => confirm(`Arrêter l'analyse de ${r.path} (${r.branch}) ?`) && cancel.mutate(r.id)}>Arrêter</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {cancel.isError && <p className="error" role="alert">{(cancel.error as Error).message}</p>}
        </section>
      </div>

      <SettingsForm />
      <Excluded />
      <Audit />
    </section>
  );
}

const FIELDS: { key: string; label: string; type: "time" | "number"; help: string; max?: number }[] = [
  { key: "sync_at", label: "Synchronisation des projets", type: "time", help: "Heure de Paris" },
  { key: "catch_up_at", label: "Revue nocturne", type: "time", help: "Heure de Paris" },
  { key: "feeds_at", label: "Lecture des flux KEV et EPSS (miroir interne)", type: "time", help: "Heure de Paris" },
  { key: "rollup_at", label: "Agrégat mensuel et purge", type: "time", help: "Heure de Paris" },
  { key: "on_demand_per_hour", label: "Analyses à la demande par utilisateur et par heure", type: "number", help: "1 à 1000", max: 1000 },
  { key: "evidence_days", label: "Conservation des preuves brutes (jours)", type: "number", help: "1 à 90", max: 90 },
  { key: "branch_run_days", label: "Conservation des analyses de branche (jours)", type: "number", help: "1 à 365", max: 365 },
  { key: "alert_drop", label: "Alerte si le score baisse d'au moins (points)", type: "number", help: "1 à 100 ; envoi au webhook d'alerte s'il est configuré", max: 100 },
  { key: "sla_immediate_days", label: "Délai de correction, réponse Immédiat (jours)", type: "number", help: "1 à 90 ; compté depuis la détection, ou depuis l'entrée dans KEV si elle vient après", max: 90 },
  { key: "sla_out_of_cycle_days", label: "Délai de correction, réponse Hors cycle (jours)", type: "number", help: "1 à 365", max: 365 },
  { key: "sla_scheduled_days", label: "Délai de correction, réponse Planifié (jours)", type: "number", help: "1 à 730 ; Différé n'a pas de délai", max: 730 },
  { key: "epss_high_pct", label: "EPSS élevé à partir de (%)", type: "number", help: "1 à 100 ; au-delà, l'exploitation est jugée probable", max: 100 },
  { key: "exception_days", label: "Durée d'une exception sans échéance écrite (jours)", type: "number", help: "1 à 365 ; au-delà, elle apparaît comme expirée", max: 365 },
];

function SettingsForm() {
  const client = useQueryClient();
  const settings = useQuery({ queryKey: ["admin-settings"], queryFn: () => api<SettingsBody>("/admin/settings") });
  const [draft, setDraft] = useState<Record<string, string>>({});
  useUnsaved(Object.keys(draft).length > 0);
  const save = useMutation({
    mutationFn: (body: Record<string, string | number>) => api("/admin/settings", { method: "PUT", body: JSON.stringify(body) }),
    onSuccess: () => { setDraft({}); client.invalidateQueries({ queryKey: ["admin-settings"] }); client.invalidateQueries({ queryKey: ["admin-audit"] }); },
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    save.mutate(Object.fromEntries(Object.entries(draft).map(([k, v]) => [k, FIELDS.find((f) => f.key === k)!.type === "number" ? Number(v) : v])));
  };
  const s = settings.data;
  return (
    <section className="group" aria-labelledby="a-settings">
      <h2 id="a-settings">Réglages</h2>
      {settings.isError && <QueryError q={settings} />}
      <form className="settings" onSubmit={submit}>
        {FIELDS.map((f) => (
          <label key={f.key}>
            <span>{f.label}</span>
            <input type={f.type} required min={f.type === "number" ? 1 : undefined} max={f.max} value={draft[f.key] ?? String(s?.values[f.key] ?? "")}
              onChange={(e) => setDraft({ ...draft, [f.key]: e.target.value })} aria-describedby={`help-${f.key}`} />
            <span id={`help-${f.key}`} className="muted small">
              {f.help}{s?.changed[f.key] && <> · modifié par {s.changed[f.key].updated_by} le {when(s.changed[f.key].updated_at)}</>}
            </span>
          </label>
        ))}
        <div className="actions">
          <button type="submit" className="primary" disabled={!Object.keys(draft).length || save.isPending}>Enregistrer</button>
          {Object.keys(draft).length > 0 && <button type="button" className="secondary" onClick={() => { setDraft({}); save.reset(); }}>Annuler les modifications</button>}
          {save.isError && <span className="error" role="alert">{(save.error as Error).message}</span>}
          {save.isSuccess && <span className="muted" role="status">Enregistré : pris en compte sans redémarrage.</span>}
        </div>
      </form>
    </section>
  );
}

function Excluded() {
  const client = useQueryClient();
  const list = useInfiniteQuery({
    queryKey: ["admin-excluded"],
    queryFn: ({ pageParam }) => api<{ items: { id: number; instance: string; path: string; excluded_reason: string | null }[]; next_cursor: number | null }>(
      `/admin/projects/excluded${pageParam ? `?cursor=${pageParam}` : ""}`),
    initialPageParam: 0,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
  const items = list.data?.pages.flatMap((p) => p.items) ?? [];
  const reinstate = useMutation({
    mutationFn: (p: { instance: string; path: string }) => api(projectUrl(p.instance, p.path), { method: "PATCH", body: JSON.stringify({ enabled: true }) }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["admin-excluded"] }),
  });
  return (
    <section className="group" aria-labelledby="a-excluded">
      <h2 id="a-excluded">Projets exclus</h2>
      <p className="muted small">Exclus à la synchronisation (projets personnels, archivés, vides, en cours de suppression ou supprimés, namespaces exclus) : ils ne comptent nulle part. Réintégrer un projet l'emporte sur la règle automatique.</p>
      {list.isError && <QueryError q={list} />}
      {list.data && !items.length ? <p className="muted">Aucun projet exclu.</p> : (
        <table aria-labelledby="a-excluded">
          <thead><tr><th scope="col">Projet</th><th scope="col">Motif</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {items.map((p) => (
              <tr key={p.id}>
                <td>{p.path}<br /><span className="muted small">{p.instance}</span></td>
                <td>{p.excluded_reason ?? "—"}</td>
                <td><button type="button" className="secondary" aria-label={`Réintégrer ${p.path}`} disabled={reinstate.isPending} onClick={() => { if (window.confirm(`Réintégrer ${p.path} ? Il sera analysé chaque nuit et comptera dans les scores.`)) reinstate.mutate(p); }}>Réintégrer</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {list.hasNextPage && <button type="button" className="secondary" disabled={list.isFetchingNextPage} onClick={() => list.fetchNextPage()}>Afficher plus de projets exclus</button>}
      {reinstate.isError && <p className="error" role="alert">{(reinstate.error as Error).message}</p>}
    </section>
  );
}

const ACTIONS: [string, string][] = [["", "toutes"], ["run", "lancements"], ["scope", "cadrage"], ["project", "projets"], ["fix", "corrections dans GitLab"],
  ["settings", "réglages"], ["instance", "workspaces"], ["sources", "clés du scheduler"], ["decision", "décisions sur les CVE"], ["cve", "issues de CVE"],
  ["profile", "profils d'exposition"]];
const FAMILY: Record<string, string> = { run: "analyse", scope: "cadrage", project: "projet", fix: "correction GitLab", settings: "réglage", instance: "workspace",
  decision: "décision CVE", cve: "CVE", sources: "clés du scheduler", profile: "profil d'exposition" };
const VERB: Record<string, string> = { create: "création", update: "modification", delete: "suppression", exclude: "exclusion", include: "réintégration",
  launch: "lancement", cancel: "annulation", decide: "décision", revoke: "levée", refuse: "refus", withdraw: "retrait", reinstate: "réintégration", sync: "synchronisation",
  put: "décision", tokens: "vérification des jetons", check: "vérification", analyse: "analyse de tous les projets", accept: "validation", extend: "prolongation",
  propose: "proposition", assign: "affectation", apply: "application", refused: "refusée par GitLab", issue: "issue créée" };
// « scope.exclude » in words: « cadrage · exclusion »; an action not listed keeps its code.
const actionLabel = (a: string) => {
  const [family, verb] = a.split(".");
  return FAMILY[family] ? `${FAMILY[family]} · ${VERB[verb] ?? verb}` : a;
};
const VALUE: Record<string, string> = { excluded: "écartée", retained: "retenue", true: "oui", false: "non", immediate: "Immédiat", out_of_cycle: "Hors cycle", scheduled: "Planifié", deferred: "Différé",
  internet: "Internet", internal: "interne", isolated: "isolé", sensitive: "sensibles", public: "publiques", high: "haute", medium: "moyenne", low: "basse" };
const show = (v: unknown) => (v == null || v === "" ? "—" : Array.isArray(v) ? v.join(", ") || "—" : typeof v === "object" ? JSON.stringify(v) : VALUE[String(v)] ?? String(v));
const FIELD: Record<string, string> = { decision: "décision", reason: "motif", response: "réponse", projects: "projets", branch: "branche", enabled: "suivi", value: "valeur", name: "nom", exposure: "exposition",
  sso: "derrière le SSO", data: "données", criticality: "criticité", comment: "commentaire", expires_at: "échéance", sonar_key: "clé SonarQube", target_level: "niveau cible", profile_id: "profil", days: "jours" };
// What only the database needs: the entry's target already says it.
const HIDDEN = new Set(["id", "project_id", "instance", "path", "target", "target_id", "author", "updated_at", "updated_by", "created_at", "key"]);
const fieldLabel = (k: string) => FIELD[k] ?? FIELDS.find((f) => f.key === k)?.label ?? k;
/** « lab:groupe/projet/check:gitlab.sast » as a person reads it. */
const targetLabel = (t: string, titles: Record<string, string> = {}) => {
  const [, where, kind, id] = /^(?:(.*)\/)?(check|activity):(.+)$/.exec(t) ?? [];
  if (!kind) return FIELDS.find((f) => f.key === t)?.label ?? t.replace(/^cve:/, "");
  return [where && (where === "organisation" ? "tous les workspaces" : where), kind === "check" ? titles[id] ?? id : practice(id)].filter(Boolean).join(" · ");
};
/** What an entry changed, field by field: « decision : retained → excluded », not two raw JSON blobs. */
function Changes({ before, after }: { before: unknown; after: unknown }) {
  const b = (before && typeof before === "object" ? before : {}) as Record<string, unknown>;
  const a = (after && typeof after === "object" ? after : {}) as Record<string, unknown>;
  const keys = [...new Set([...Object.keys(b), ...Object.keys(a)])].filter((k) => !HIDDEN.has(k) && show(b[k]) !== show(a[k]));
  if (!keys.length) return <>—</>;
  return <ul className="audit-changes">{keys.map((k) => <li key={k}><span className="muted">{fieldLabel(k)} :</span> {k in b ? <>{show(b[k])} → </> : null}{show(a[k])}</li>)}</ul>;
}

export function Audit({ heading = true }: { heading?: boolean }) {
  const [action, setAction] = useState("");
  const log = useInfiniteQuery({
    queryKey: ["admin-audit", action],
    queryFn: ({ pageParam }) => api<{ items: { at: string; actor: string; action: string; target: string; before: unknown; after: unknown }[]; next_before: string | null; next_target: string | null }>(
      `/admin/audit?${new URLSearchParams({ ...(action ? { action } : {}), ...pageParam })}`),
    initialPageParam: {} as Record<string, string>,
    getNextPageParam: (last) => (last.next_before ? { before: last.next_before, before_target: last.next_target ?? "" } : undefined),
  });
  const rows = log.data?.pages.flatMap((p) => p.items) ?? [];
  const checks = useQuery({ queryKey: ["checks"], queryFn: () => api<Check[]>("/checks"), staleTime: Infinity });
  const titles = Object.fromEntries((checks.data ?? []).map((c) => [c.id, c.title]));
  return (
    <section className="group" aria-label="Journal d'audit">
      {heading && <h2 id="a-audit">Journal d'audit</h2>}
      <Select label="Action" value={action} onChange={setAction} options={ACTIONS} />
      {log.isError && ((log.error as ApiError).status === 404 ? <p className="muted">Le journal est réservé aux administrateurs, aux auditeurs et à la cellule cyber. <Link to="/">Revenir au tableau de bord</Link></p> : <QueryError q={log} />)}
      {log.isError && !log.data ? null : log.data && !rows.length ? <p className="muted">Aucune entrée.</p> : (
        <div className="table-scroll"><table aria-label="Journal d'audit">
          <thead><tr><th scope="col">Date</th><th scope="col">Auteur</th><th scope="col">Action</th><th scope="col">Cible</th><th scope="col">Détail</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={`${r.at}-${r.target}`}>
                <td>{when(r.at)}</td><td>{r.actor}</td><td title={r.action}>{actionLabel(r.action)}</td>
                <td className="small">{/^(cve:)?(CVE|GHSA)-/.test(r.target) ? <Link to={`/vulnerabilites/cve/${encodeURIComponent(targetLabel(r.target))}`}>{targetLabel(r.target)}</Link> : <span title={r.target}>{targetLabel(r.target, titles)}</span>}</td>
                <td className="small"><Changes before={r.before} after={r.after} /></td>
              </tr>
            ))}
          </tbody>
        </table></div>
      )}
      {log.hasNextPage && <button type="button" className="secondary" onClick={() => log.fetchNextPage()}>Plus ancien</button>}
    </section>
  );
}
