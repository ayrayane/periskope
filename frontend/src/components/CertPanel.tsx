// A CVE in our context, on its follow-up sheet: what is known of the threat, each source's score, each project's environmental score
// and response, the cyber cell's decisions, and the form to decide (the cell) or to propose (a Maintainer of the group or project).
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormEvent, useEffect, useId, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { Where } from "./GroupNav";
import { Segmented } from "./TableTools";
import { api, ApiError, CveContext, CveProject, Decision, DecisionScope, Direction, Response as Resp } from "../api";
import { cvss, day, decisionLabel, DIRECTIONS, JUSTIFICATION, pct, REASONS, scopeLabel, STATUS, statusOf } from "../cert";
import Select from "./Select";
import { Due, Response, RESPONSES, SevTag } from "./Vulns";

const ORDER = RESPONSES.map(([k]) => k) as Resp[];
const LABEL = Object.fromEntries(RESPONSES.map(([k, l]) => [k, l])) as Record<Resp, string>;

/** What a decision changes: the sheet, the queue, the lists and the menu's count. */
function invalidate(client: ReturnType<typeof useQueryClient>, key: string) {
  const all = () => { for (const k of ["cve-context", "cert-queue", "cert-summary", "vulns", "cve-sheet"]) client.invalidateQueries({ queryKey: k === "cve-context" || k === "cve-sheet" ? [k, key] : [k] }); };
  all();
  // Scores and the history are computed again in the background after the answer: read them once more when that is done.
  setTimeout(all, 4000);
}

/** Refuse a proposal: the reason goes to the team, so it is asked for before the refusal leaves. */
export function RefuseButton({ disabled, onRefuse }: { disabled?: boolean; onRefuse: (reason: string) => void }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const id = useId();
  if (!open) return <button type="button" className="secondary" disabled={disabled} onClick={() => setOpen(true)}>Refuser</button>;
  return (
    <form className="cert-refuse" onSubmit={(e) => { e.preventDefault(); if (reason.trim()) { onRefuse(reason.trim()); setOpen(false); setReason(""); } }}>
      <label className="sr-only" htmlFor={id}>Motif du refus, lu par l'équipe</label>
      <input id={id} autoFocus maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Motif du refus, lu par l'équipe" />
      <button type="submit" className="secondary" disabled={disabled || !reason.trim()}>Confirmer le refus</button>
      <button type="button" className="link" onClick={() => setOpen(false)}>Annuler</button>
    </form>
  );
}

export function useCveContext(key: string) {
  return useQuery({ queryKey: ["cve-context", key], queryFn: () => api<CveContext>(`/cves/${encodeURIComponent(key)}/context`) });
}

export function ThreatCard({ c }: { c: CveContext }) {
  const f = c.facts;
  return (
    <section className="card" aria-labelledby="threat-title">
      <h2 id="threat-title">Menace et scores</h2>
      <p className="card-sub">Ce qu'on sait de l'exploitation, et le score CVSS de chaque source</p>
      <ul className="cert-facts">
        <li>{f.kev ? <span className="badge tone-fail">Exploitée (KEV){f.kev_added ? ` depuis le ${day(f.kev_added)}` : ""}</span> : <span className="badge tone-muted">{f.kev_read === false ? "KEV : catalogue non configuré" : "KEV : non"}</span>}
          {f.ransomware && <span className="badge tone-fail">Campagne de rançongiciel</span>}</li>
        <li>{f.certfr ? <a className="badge tone-fail" href={`https://www.cert.ssi.gouv.fr/alerte/${f.certfr}/`} target="_blank" rel="noreferrer">Alerte CERT-FR {f.certfr}{f.certfr_published ? ` du ${day(f.certfr_published)}` : ""}</a>
          : <span className="badge tone-muted">{f.certfr_read === false ? "CERT-FR : alertes non configurées" : "CERT-FR : aucune alerte"}</span>}</li>
        <li><span className={`badge ${f.epss_peak != null && f.epss_peak >= f.threshold ? "tone-warn" : "tone-muted"}`}
          title="Probabilité d'exploitation dans les 30 jours (EPSS), au plus haut des 30 derniers jours">EPSS {pct(f.epss_peak ?? f.epss)}{f.epss != null && f.epss_peak != null && f.epss_peak > f.epss ? ` (aujourd'hui ${pct(f.epss)})` : ""} · seuil {pct(f.threshold)}</span></li>
      </ul>
      {c.sources.length > 0 && (
        <>
          <h3 className="vulns-sub">Score de chaque source {c.contested && <span className="badge tone-warn" title="Les sources s'écartent de 2 points ou plus : la cellule cyber tranche">Score contesté</span>}</h3>
          <table className="vuln-table" aria-label="Score CVSS de chaque source">
            <thead><tr><th scope="col">Source</th><th scope="col" className="num">CVSS</th><th scope="col">Vecteur</th></tr></thead>
            <tbody>{c.sources.map((s) => <tr key={s.source}><td>{s.source}</td><td className="num">{cvss(s.score)}</td><td className="mono small break">{s.vector}</td></tr>)}</tbody>
          </table>
          <p className="muted small">{c.decisions.some((d) => d.direction === "source" && statusOf(d) === "active")
            ? "La cellule cyber a retenu une source : son vecteur sert de base dans les projets que couvre sa décision."
            : "Periskope retient le score le plus haut, par prudence, jusqu'à ce que la cellule cyber retienne une source."}</p>
        </>
      )}
    </section>
  );
}

export function ProjectsCard({ c }: { c: CveContext }) {
  if (!c.projects.length) return null;
  return (
    <section className="card" aria-labelledby="ctx-projects-title">
      <h2 id="ctx-projects-title">Dans nos projets</h2>
      <p className="card-sub">Le score recalculé avec le profil d'environnement de chaque projet, la réponse de la politique et celle qui s'applique après décision de la cellule cyber</p>
      <table className="vuln-table" aria-labelledby="ctx-projects-title">
        <thead><tr><th scope="col">Projet</th><th scope="col">CVSS de base → chez nous</th><th scope="col">Politique → réponse</th><th scope="col">Échéance</th></tr></thead>
        <tbody>{c.projects.map((p) => <ProjectRow key={`${p.instance}/${p.path}`} p={p} />)}</tbody>
      </table>
    </section>
  );
}

function ProjectRow({ p }: { p: CveProject }) {
  return (
    <tr>
      <td><Link to={`/p/${p.instance}/${p.path}?vue=vulnerabilites`}>{p.path.split("/").at(-1)}</Link>
        <Where instance={p.instance} path={p.path} extra={`${p.exposed ? " · en production" : " · hors production"}${p.profile ? ` · profil ${p.profile}` : ""}${p.dev_only ? " · dépendance de build ou de test" : ""}`} /></td>
      <td>{p.base_score != null ? <span className="cert-score">{cvss(p.base_score)} <span aria-hidden="true">→</span><span className="sr-only">devient</span> {cvss(p.env_score)} <SevTag s={p.env_severity} /></span>
        : <SevTag s={p.severity} />}
        {p.env_vector && <span className="muted small vuln-title mono break" title="Vecteur environnemental">{p.env_vector.split("/").filter((m) => /^(CR|IR|AR|M\w+):/.test(m)).join(" ")}</span>}</td>
      <td>{p.policy !== p.response ? <span className="cert-score"><Response r={p.policy} /> <span aria-hidden="true">→</span><span className="sr-only">devient</span> <Response r={p.response} /></span> : <Response r={p.response} />}
        {p.decision && <span className="muted small vuln-title">décision de la cellule cyber</span>}</td>
      <td>{p.deadline_at ? <Due at={Date.parse(p.deadline_at)} /> : "sans délai"}</td>
    </tr>
  );
}

export function DecisionsCard({ c }: { c: CveContext }) {
  const client = useQueryClient();
  const act = useMutation({
    mutationFn: ({ d, what, reason }: { d: Decision; what: "accept" | "refuse" | "extend" | "revoke"; reason?: string }) => what === "revoke"
      ? api(`/decisions/${d.id}`, { method: "DELETE" })
      : api(`/decisions/${d.id}/${what}`, { method: "POST", body: JSON.stringify(what === "extend" ? { days: 90 } : what === "refuse" ? { reason } : {}) }),
    onSuccess: () => invalidate(client, c.key),
  });
  return (
    <section className="card" aria-labelledby="decisions-title">
      <h2 id="decisions-title">Décisions de la cellule cyber</h2>
      <p className="card-sub">Chaque décision garde ce qui était connu ce jour-là : une entrée dans KEV ou CERT-FR, un EPSS au-dessus du seuil ou un CVSS revu à la hausse
        la lève ; une source retenue se lève quand une source revoit son vecteur</p>
      {c.decisions.length === 0 ? <p className="muted">Aucune décision : la politique automatique s'applique.</p> : (
        <ul className="cert-decisions">
          {c.decisions.map((d) => { const status = statusOf(d); return (
            <li key={d.id}>
              <div className="cert-decision-head">
                <span className={`badge ${STATUS[status][1]}`}>{STATUS[status][0]}</span>
                <strong>{decisionLabel(d, LABEL)}</strong> <span>pour {scopeLabel(d)}</span>
              </div>
              <ul className="plain small">{d.justifications.map((j) => <li key={j}>{JUSTIFICATION[j] ?? j}</li>)}</ul>
              {d.protection && <p className="small">Protection : {d.protection}</p>}
              {d.comment && <p className="small">« {d.comment} »</p>}
              {/* What the decision stood on: an auditor judges it on that day's facts, not on today's. */}
              <p className="muted small">Connu ce jour-là : {[d.snapshot.kev ? "exploitée (KEV)" : "pas au catalogue KEV", d.snapshot.certfr ? "alerte CERT-FR" : "aucune alerte CERT-FR",
                d.snapshot.epss != null && `EPSS ${pct(d.snapshot.epss)}`, d.snapshot.cvss != null && `CVSS ${cvss(d.snapshot.cvss)}`].filter(Boolean).join(", ")}.</p>
              <p className="muted small">
                {d.proposed_by && <>Proposée par {d.proposed_by} le {day(d.created_at)}. </>}
                {d.decided_by && d.status !== "refused" && <>Décidée par {d.decided_by} le {day(d.decided_at)}. </>}
                {status === "active" && <>Jusqu'au {day(d.expires_at)}. </>}
                {status === "expired" && d.status === "active" && <>Arrivée à échéance le {day(d.expires_at)}. </>}
                {d.closed_at && <>{STATUS[d.status][0]} le {day(d.closed_at)}{d.closed_reason ? ` : ${d.closed_reason}` : ""}.</>}
              </p>
              <div className="row-actions">
                {c.can_decide && d.status === "proposed" && <>
                  <RefuseButton disabled={act.isPending} onRefuse={(reason) => act.mutate({ d, what: "refuse", reason })} />
                  <button type="button" className="primary" disabled={act.isPending} onClick={() => act.mutate({ d, what: "accept" })}>Valider</button></>}
                {c.can_decide && status === "active" && <>
                  <button type="button" className="secondary" disabled={act.isPending} onClick={() => act.mutate({ d, what: "extend" })}>Prolonger de 90 jours</button>
                  <button type="button" className="secondary" disabled={act.isPending} onClick={() => { if (window.confirm("Retirer cette décision ? La politique automatique s'appliquera de nouveau.")) act.mutate({ d, what: "revoke" }); }}>Retirer</button></>}
                {!c.can_decide && d.status === "proposed" && d.proposed_by === c.me &&
                  <button type="button" className="secondary" disabled={act.isPending} onClick={() => { if (window.confirm("Retirer votre proposition ?")) act.mutate({ d, what: "revoke" }); }}>Retirer ma proposition</button>}
              </div>
            </li>
          ); })}
        </ul>
      )}
      {act.isError && <p className="error" role="alert">{(act.error as Error).message}</p>}
    </section>
  );
}

const groupsOf = (path: string) => path.split("/").slice(0, -1).map((_, i, a) => a.slice(0, i + 1).join("/"));

/** Decide (the cyber cell) or propose (a Maintainer): direction, new response, scope, reasons, protection, comment, how long. */
export function DecisionForm({ c }: { c: CveContext }) {
  const client = useQueryClient();
  const proposable = (instance: string, path: string) => c.can_decide || c.can_propose.some((x) => {
    const [i, p] = [x.slice(0, x.indexOf(":")), x.slice(x.indexOf(":") + 1)];
    return i === instance && (path === p || path.startsWith(p + "/"));
  });
  const targets = {
    instance: [...new Set(c.projects.map((p) => p.instance))].map((i) => ({ instance: i, path: null as string | null, label: i })),
    group: [...new Map(c.projects.flatMap((p) => groupsOf(p.path).map((g) => [`${p.instance}:${g}`, { instance: p.instance, path: g as string | null, label: g }]))).values()]
      .filter((t) => proposable(t.instance, t.path!)),
    project: c.projects.filter((p) => proposable(p.instance, p.path)).map((p) => ({ instance: p.instance, path: p.path as string | null, label: p.path })),
  };
  const scopes: [DecisionScope, string][] = ([["org", "Tout le tenant"], ["instance", "Un workspace"], ["group", "Un groupe"], ["project", "Un projet"]] as [DecisionScope, string][])
    .filter(([s]) => c.can_decide || (s !== "org" && s !== "instance" && targets[s].length > 0));
  // An exploited CVE is confirmed more often than lowered. Confirming changes no urgency and starts from the widest scope; any other
  // decision starts from the narrowest: one for the whole park is chosen, never fallen into.
  const exploited = c.facts.kev || !!c.facts.certfr;
  const start = (d: Direction): DecisionScope => (d === "confirm" ? scopes[0] : scopes.at(-1))?.[0] ?? "project";
  const [direction, setDirection] = useState<Direction>(c.can_decide && exploited ? "confirm" : "lower");
  const [scope, setScope] = useState<DecisionScope>(start(direction));
  const [source, setSource] = useState<string | null>(null);
  const [target, setTarget] = useState(0);
  const [reasons, setReasons] = useState<string[]>([]);
  const [level, setLevel] = useState<Resp | null>(null);
  const [protection, setProtection] = useState("");
  const [comment, setComment] = useState("");
  const [days, setDays] = useState(90);
  const save = useMutation({
    mutationFn: (body: object) => api<Decision>(`/cves/${encodeURIComponent(c.key)}/decisions`, { method: "POST", body: JSON.stringify(body) }),
    onSuccess: () => { setReasons([]); setComment(""); setProtection(""); setLevel(null); invalidate(client, c.key); },
  });
  const box = useRef<HTMLDetailsElement>(null);
  const asked = useLocation().hash === "#decider";
  useEffect(() => { if (asked) box.current?.scrollIntoView?.({ block: "start" }); }, [asked]);
  if (!scopes.length) return null;
  // The most urgent response among the projects in scope: what a decision moves from.
  const chosen = scope === "org" ? null : targets[scope][Math.min(target, targets[scope].length - 1)];
  const inScope = c.projects.filter((p) => !chosen || (p.instance === chosen.instance && (!chosen.path || p.path === chosen.path || p.path.startsWith(chosen.path + "/"))));
  const current = inScope.length ? ORDER[Math.min(...inScope.map((p) => ORDER.indexOf(p.policy)))] : "out_of_cycle";
  const floor = exploited && inScope.some((p) => p.exposed);
  const levels = ORDER.filter((k) => direction === "lower" ? ORDER.indexOf(k) > ORDER.indexOf(current) : direction === "raise" ? ORDER.indexOf(k) < ORDER.indexOf(current) : false);
  const blocked = (k: Resp) => direction === "lower" && floor && ORDER.indexOf(k) > ORDER.indexOf("out_of_cycle");
  const picked = level && levels.includes(level) && !blocked(level) ? level : levels.find((k) => !blocked(k)) ?? null;
  const allowed = REASONS[direction];
  const chosenReasons = reasons.filter((r) => allowed.includes(r));
  const sources = c.sources.length > 1 ? c.sources : [];
  // Never preselected: the source retained is a choice the cell makes.
  const pickedSource = direction === "source" ? source : null;
  const missing = direction === "source" ? (!pickedSource ? "Choisissez la source." : !comment.trim() ? "Dites pourquoi cette source a raison." : "")
    : direction !== "confirm" && !chosenReasons.length ? "Cochez au moins une raison."
    : (direction === "lower" || direction === "raise") && !picked ? "Aucun niveau possible dans ce sens."
    : chosenReasons.includes("protection") && !protection.trim() ? "Nommez la protection et qui la maintient." : "";
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (missing) return;
    save.mutate({ scope, instance: chosen?.instance ?? null, path: chosen?.path ?? null, direction, response: direction === "lower" || direction === "raise" ? picked : null,
      justifications: chosenReasons, protection: protection.trim() || null, comment: comment.trim() || null, days, source: pickedSource });
  };
  return (
    // Folded: a developer reads past it, the cell opens it, or lands on it open from its queue (#decider).
    <details ref={box} className="card fold cert-form" open={asked || undefined}>
      <summary><h2>{c.can_decide ? "Décider pour cette CVE" : "Proposer une décision à la cellule cyber"}</h2><span className="muted small">{c.can_decide ? "baisser, monter, non concerné, source retenue" : "non concerné, ou une autre urgence"}</span></summary>
      <p className="card-sub">{c.can_decide ? "Elle s'applique tout de suite, et se lève toute seule si la menace change"
        : "La cellule cyber la valide ou la refuse ; elle ne change rien avant"}</p>
      <form onSubmit={submit}>
        <fieldset>
          <legend>Sens</legend>
          <div className="cert-choices">
            {DIRECTIONS.filter(([k]) => k !== "source" || sources.length > 0).map(([k, label, hint]) => (
              <label key={k} className={`cert-choice${direction === k ? " on" : ""}`}>
                <input type="radio" name="direction" checked={direction === k} onChange={() => { setDirection(k); setScope(start(k)); setTarget(0); }} />
                <span><strong>{label}</strong><span className="muted small">{hint}</span></span>
              </label>
            ))}
          </div>
        </fieldset>
        {(direction === "lower" || direction === "raise") && (
          <fieldset>
            <legend>Nouvelle réponse <span className="muted small">la politique dit {LABEL[current]}</span></legend>
            {levels.length === 0 ? <p className="muted small">{direction === "raise" ? "Déjà au niveau le plus urgent." : "Déjà au niveau le plus bas."}</p> : (
              <Segmented label="Nouvelle réponse" value={picked} onChange={setLevel} disabled={blocked}
                options={levels.map((k) => [k, LABEL[k], blocked(k) ? "Sous le plancher" : undefined] as const)} />
            )}
            {direction === "lower" && floor && <p className="notice small">Plancher : une CVE exploitée (KEV ou CERT-FR) qui tourne en prod ne descend pas sous Hors cycle.
              Pour l'écarter, choisissez « Non concerné » avec sa justification.</p>}
          </fieldset>
        )}
        {direction === "source" && (
          <fieldset>
            <legend>Source retenue <span className="muted small">son vecteur devient la base, puis le profil et la politique s'appliquent</span></legend>
            <Segmented label="Source retenue" value={pickedSource} onChange={setSource} options={sources.map((x) => [x.source, `${x.source} · ${cvss(x.score)}`] as const)} />
          </fieldset>
        )}
        <fieldset>
          <legend>Portée</legend>
          <Segmented label="Portée" value={scope} onChange={(k) => { setScope(k); setTarget(0); }} options={scopes} />
          {scope !== "org" && (
            <div className="cert-target">
              <Select label={scope === "instance" ? "Workspace" : scope === "group" ? "Groupe" : "Projet"} hideLabel value={String(target)}
                options={targets[scope].map((t, i) => [String(i), t.label] as const)} onChange={(v) => setTarget(Number(v))} />
            </div>
          )}
          <p className="muted small">{inScope.length} projet{inScope.length > 1 ? "s" : ""} touché{inScope.length > 1 ? "s" : ""} parmi ceux que vous voyez.</p>
          {(scope === "org" || scope === "instance") && <p className="notice small">Une décision pour {scope === "org" ? "tout le tenant" : "tout un workspace"} est lue par
            toutes les équipes, commentaire compris.</p>}
        </fieldset>
        {direction !== "confirm" && direction !== "source" && (
          <fieldset>
            <legend>Pourquoi <span className="muted small">au moins une raison</span></legend>
            {allowed.map((r) => (
              <label key={r} className="cert-check">
                <input type="checkbox" checked={reasons.includes(r)} onChange={(e) => setReasons(e.target.checked ? [...reasons, r] : reasons.filter((x) => x !== r))} />
                <span>{JUSTIFICATION[r]}</span>
              </label>
            ))}
            {chosenReasons.includes("protection") && (
              <label className="cert-field">Quelle protection, et qui la maintient ?
                <textarea rows={2} maxLength={1000} value={protection} onChange={(e) => setProtection(e.target.value)} placeholder="Ex. : règle WAF devant le service, équipe réseau" />
              </label>
            )}
          </fieldset>
        )}
        <label className="cert-field">{direction === "source" ? "Pourquoi cette source a raison" : "Commentaire"}
          <textarea rows={3} maxLength={2000} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Le contexte, la preuve, le ticket…" />
        </label>
        {/* Every decision ends, a confirmation too: the cell looks at it again then. */}
        <fieldset>
          <legend>Valable</legend>
          <Segmented label="Durée" value={days} onChange={setDays} options={[30, 60, 90, 180, 365].map((d) => [d, `${d} jours`] as const)} />
        </fieldset>
        <div className="cert-lapse">
          <strong className="small">Levée automatiquement si</strong>
          <ul className="plain small">
            {/* A raise already says the threat is worse, a retained source is about the score alone: a worse threat lifts neither. */}
            {direction !== "raise" && direction !== "source" && <>
              <li>la CVE entre dans KEV ou dans une alerte CERT-FR ;</li>
              {(c.facts.epss_peak ?? c.facts.epss ?? 0) < c.facts.threshold ? <li>son EPSS dépasse {pct(c.facts.threshold)} ;</li>
                : <li className="muted">(son EPSS est déjà au-dessus du seuil de {pct(c.facts.threshold)} : il ne la lèvera pas) ;</li>}
              <li>son score CVSS est revu à la hausse ;</li></>}
            {direction === "source" && <li>une source revoit son score ;</li>}
            <li>la durée choisie est écoulée.</li>
          </ul>
        </div>
        <div className="row-actions">
          <button type="submit" className="primary" disabled={!!missing || save.isPending}>{c.can_decide ? "Enregistrer la décision" : "Proposer à la cellule cyber"}</button>
          {missing && <span className="muted small">{missing}</span>}
        </div>
        {save.isError && <p className="error" role="alert">{save.error instanceof ApiError ? save.error.message : String(save.error)}</p>}
        {save.isSuccess && <p className="small" role="status">{save.data.status === "proposed" ? "Proposition envoyée à la cellule cyber." : "Décision enregistrée, inscrite au journal d'audit."}</p>}
      </form>
    </details>
  );
}
