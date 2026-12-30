// What the automatic policy cannot settle alone, for the cyber cell (the auditor reads it, without actions): new exploitations touching the park, team proposals, decisions lifted
// because the threat changed, decisions ending soon, CVEs whose sources disagree on the CVSS score. The rest follows the policy.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError, CertQueue as Queue, Decision, DtWork, meQuery, QueueKey } from "../api";
import { cvss, day, decisionLabel, JUSTIFICATION, scopeLabel, STATUS, statusOf } from "../cert";
import { RefuseButton } from "../components/CertPanel";
import { QueryError, Skeleton } from "../components/status";
import { Response, RESPONSES } from "../components/Vulns";

type Kind = keyof Queue["counts"];
const KINDS: [Kind, string, string][] = [
  ["threats", "Nouvelles exploitations", "tone-fail"], ["proposals", "Propositions des équipes", "tone-info"],
  ["lapsed", "Décisions remises en cause", "tone-warn"], ["expiring", "Expirent sous 15 jours", "tone-muted"], ["contested", "Scores contestés", "tone-warn"],
];
const LABEL = Object.fromEntries(RESPONSES.map(([k, l]) => [k, l]));
const sheet = (key: string) => `/vulnerabilites/cve/${encodeURIComponent(key)}`;

interface Row { id: string; kind: Kind; key: string; what: string; reason: string; projects: string; response?: string | null; decision?: Decision }

function keyRow(kind: Kind, x: QueueKey): Row {
  const reason = kind === "threats"
    ? [x.kev_added && `Entrée dans KEV le ${day(x.kev_added)}`, x.certfr && `Alerte CERT-FR ${x.certfr}${x.certfr_published ? ` du ${day(x.certfr_published)}` : ""}`].filter(Boolean).join(" · ")
    : `Les sources s'écartent : ${Object.entries(x.sources).sort((a, b) => b[1].score - a[1].score).map(([s, v]) => `${s} ${cvss(v.score)}`).join(", ")}`;
  return { id: `${kind}:${x.key}`, kind, key: x.key, what: x.title ?? "", reason,
    projects: `${x.projects} projet${x.projects > 1 ? "s" : ""} sans décision · ${x.prod} en prod`, response: x.response };
}

function decisionRow(kind: Kind, d: Decision): Row {
  const what = `${decisionLabel(d, LABEL)} pour ${scopeLabel(d)}`;
  const reason = kind === "proposals" ? [`${d.proposed_by} : ${d.justifications.map((j) => JUSTIFICATION[j] ?? j).join(" ; ")}`,
    d.protection && `protection : ${d.protection}`, d.comment && `« ${d.comment} »`].filter(Boolean).join(" — ")
    : kind === "lapsed" ? `${STATUS[statusOf(d)][0]} le ${day(d.closed_at ?? d.expires_at)} : ${d.closed_reason ?? "durée écoulée"}` : `Expire le ${day(d.expires_at)}`;
  // A lifted decision no longer holds: the response it set is not the one in force, the sheet tells the current one.
  return { id: `${kind}:${d.id}`, kind, key: d.key, what, reason, projects: d.scope === "org" ? "tout le tenant" : d.path ?? d.instance ?? "",
    response: kind === "lapsed" ? null : d.response, decision: d };
}

export default function CertQueue() {
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["cert-queue"], queryFn: () => api<Queue>("/cert/queue"), refetchInterval: 60_000 });
  const me = useQuery(meQuery);
  // Expired Dependency-Track exceptions are accepted risks past their date: the cell reviews them with the rest.
  const expired = useQuery({ queryKey: ["dt-work", ""], queryFn: () => api<DtWork>("/dt/work"), staleTime: 60_000 }).data?.expired_exceptions ?? 0;
  // The auditor reads the queue; only the cyber cell and admins act on it.
  const acts = !!(me.data?.cert || me.data?.admin);
  const [filter, setFilter] = useState<Kind | "all">("all");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const act = useMutation({
    mutationFn: async (todo: { d: Decision; what: "accept" | "refuse" | "extend" | "revoke"; reason?: string }[]) => {
      for (const { d, what, reason } of todo) {
        await (what === "revoke" ? api(`/decisions/${d.id}`, { method: "DELETE" })
          : api(`/decisions/${d.id}/${what}`, { method: "POST", body: JSON.stringify(what === "extend" ? { days: 90 } : what === "refuse" ? { reason } : {}) }));
      }
    },
    onSuccess: () => { setSelected(new Set()); for (const k of ["cert-queue", "cert-summary", "vulns", "cve-context", "cve-sheet"]) client.invalidateQueries({ queryKey: [k] }); },
  });
  if (q.isError) return <><h1 tabIndex={-1}>À arbitrer</h1>{(q.error as ApiError).status === 404
    ? <p className="error" role="alert">Cet espace est réservé à la cellule cyber, aux auditeurs et aux administrateurs de Periskope.</p> : <QueryError q={q} />}</>;
  const data = q.data;
  const rows: Row[] = data ? [
    ...data.threats.map((x) => keyRow("threats", x)), ...data.proposals.map((d) => decisionRow("proposals", d)),
    ...data.lapsed.map((d) => decisionRow("lapsed", d)), ...data.expiring.map((d) => decisionRow("expiring", d)), ...data.contested.map((x) => keyRow("contested", x)),
  ] : [];
  const shown = rows.filter((r) => filter === "all" || r.kind === filter);
  // Only what the filter shows is acted on: a ticked row hidden by a later filter never changes silently.
  const picked = shown.filter((r) => selected.has(r.id) && r.decision);
  const selectable = shown.filter((r) => r.decision);
  // A grouped action changes decisions for whole teams: said in numbers and confirmed first.
  const bulk = (what: "extend" | "accept", rs: Row[]) => {
    if (window.confirm(`${what === "accept" ? "Valider" : "Prolonger de 90 jours"} ${rs.length} décision${rs.length > 1 ? "s" : ""} ? Elles s'appliquent aussitôt aux projets concernés.`))
      act.mutate(rs.map((r) => ({ d: r.decision!, what })));
  };
  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  return (
    <article>
      <header className="page-head banner">
        <h1 tabIndex={-1}>À arbitrer</h1>
        <p className="muted">Ce que la politique automatique ne tranche pas seule. Le reste suit KEV, EPSS, CERT-FR, les profils d'environnement et SSVC sans intervention.
          {!acts && me.data && " Lecture seule : seule la cellule cyber agit ici."}</p>
      </header>
      {q.isLoading && <Skeleton lines={8} label="Chargement de la file…" />}
      {data && (
        <>
          <div className="status-filter" role="group" aria-label="Motif">
            <button type="button" aria-pressed={filter === "all"} onClick={() => setFilter("all")} title="Nombre de CVE concernées">Tout <span className="sf-count">{data.total}</span></button>
            {KINDS.map(([k, label]) => <button key={k} type="button" aria-pressed={filter === k} onClick={() => setFilter(k)}>{label} <span className="sf-count">{data.counts[k]}</span></button>)}
          </div>
          {picked.length > 0 && (
            <div className="cert-bulk" role="region" aria-label="Actions sur la sélection">
              <strong>{picked.length} sélectionnée{picked.length > 1 ? "s" : ""}</strong>
              {picked.some((r) => r.kind === "expiring") && <button type="button" className="secondary" disabled={act.isPending}
                onClick={() => bulk("extend", picked.filter((r) => r.kind === "expiring"))}>Prolonger de 90 jours</button>}
              {picked.some((r) => r.kind === "proposals") && <button type="button" className="primary" disabled={act.isPending}
                onClick={() => bulk("accept", picked.filter((r) => r.kind === "proposals"))}>Valider les propositions</button>}
              <button type="button" className="link" onClick={() => setSelected(new Set())}>Désélectionner</button>
            </div>
          )}
          {act.isError && <p className="error" role="alert">{(act.error as Error).message}</p>}
          {expired > 0 && <p className="notice"><strong>{expired} exception{expired > 1 ? "s" : ""} Dependency-Track expirée{expired > 1 ? "s" : ""}</strong> : risques acceptés dont l'échéance est passée.{" "}
            <Link to="/vulnerabilites?vue=exceptions">Les revoir dans Exceptions</Link></p>}
          <section className="card" aria-labelledby="queue-title">
            <h2 id="queue-title" className="sr-only">Sujets</h2>
            {shown.length === 0 ? <p className="muted">Rien à arbitrer{filter !== "all" ? " pour ce motif" : ""} : la politique s'applique.</p> : (
              <table className="vuln-table" aria-labelledby="queue-title">
                <thead><tr>{acts && <th scope="col">{selectable.length > 0 && <label className="cell-check"><input type="checkbox" aria-label="Tout sélectionner"
                  checked={selectable.every((r) => selected.has(r.id))} onChange={(e) => setSelected(e.target.checked ? new Set(selectable.map((r) => r.id)) : new Set())} /></label>}</th>}<th scope="col">CVE</th><th scope="col">Motif</th><th scope="col">Portée</th><th scope="col">Réponse</th>{acts && <th scope="col"><span className="sr-only">Actions</span></th>}</tr></thead>
                <tbody>
                  {shown.map((r) => {
                    const [, label, tone] = KINDS.find(([k]) => k === r.kind)!;
                    return (
                      <tr key={r.id} className={selected.has(r.id) ? "selected" : undefined}>
                        {acts && <td>{r.decision && <label className="cell-check"><input type="checkbox" checked={selected.has(r.id)} onChange={() => toggle(r.id)} aria-label={`Sélectionner ${r.key}`} /></label>}</td>}
                        <td>{acts && (r.kind === "threats" || r.kind === "contested" || r.kind === "lapsed") ? <span className="vuln-id">{r.key}</span> : <Link to={sheet(r.key)} className="vuln-id">{r.key}</Link>}{r.what && <span className="muted small vuln-title">{r.what}</span>}</td>
                        <td><span className={`badge ${tone}`}>{label}</span><span className="small vuln-title">{r.reason}</span></td>
                        <td className="small">{r.projects}</td>
                        <td><Response r={r.response} /></td>
                        {acts && <td>
                          <div className="row-actions">
                            {acts && r.kind === "proposals" && <>
                              <RefuseButton disabled={act.isPending} onRefuse={(reason) => act.mutate([{ d: r.decision!, what: "refuse", reason }])} />
                              <button type="button" className="primary" disabled={act.isPending} aria-label={`Valider la proposition sur ${r.key}`} onClick={() => act.mutate([{ d: r.decision!, what: "accept" }])}>Valider</button></>}
                            {acts && r.kind === "expiring" && <>
                              <button type="button" className="secondary" disabled={act.isPending} aria-label={`Retirer la décision sur ${r.key}`}
                                onClick={() => { if (window.confirm(`Retirer la décision sur ${r.key} ? La politique automatique s'appliquera de nouveau.`)) act.mutate([{ d: r.decision!, what: "revoke" }]); }}>Retirer</button>
                              <button type="button" className="primary" disabled={act.isPending} aria-label={`Prolonger de 90 jours la décision sur ${r.key}`} onClick={() => act.mutate([{ d: r.decision!, what: "extend" }])}>Prolonger de 90 jours</button></>}
                            {(r.kind === "threats" || r.kind === "contested" || r.kind === "lapsed") && <Link className="button-link" to={`${sheet(r.key)}#decider`}>Décider<span className="sr-only"> : {r.key}</span></Link>}
                          </div>
                        </td>}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </section>
          <p className="muted small">Valider une proposition d'équipe l'applique au nom de l'équipe et de la cellule cyber (quatre yeux). Une décision levée laisse de nouveau la politique s'appliquer.</p>
        </>
      )}
    </article>
  );
}
