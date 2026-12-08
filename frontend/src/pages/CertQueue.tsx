// What the automatic policy cannot settle alone, for the CERT: new exploitations touching the park, team proposals, decisions lifted
// because the threat changed, decisions ending soon, CVEs whose sources disagree on the CVSS score. The rest follows the policy.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api, CertQueue as Queue, Decision, QueueKey } from "../api";
import { cvss, day, DIRECTION, JUSTIFICATION, scopeLabel } from "../cert";
import { Skeleton } from "../components/status";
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
  return { id: `${kind}:${x.key}`, kind, key: x.key, what: x.title ?? "", reason, projects: `${x.projects} · ${x.prod} en prod`, response: x.response };
}

function decisionRow(kind: Kind, d: Decision): Row {
  const what = `${DIRECTION[d.direction]}${d.response ? ` à ${LABEL[d.response]}` : ""} pour ${scopeLabel(d)}`;
  const reason = kind === "proposals" ? `${d.proposed_by} : ${d.justifications.map((j) => JUSTIFICATION[j] ?? j).join(" ; ")}${d.comment ? ` — « ${d.comment} »` : ""}`
    : kind === "lapsed" ? `Levée le ${day(d.closed_at)} : ${d.closed_reason}` : `Expire le ${day(d.expires_at)}`;
  return { id: `${kind}:${d.id}`, kind, key: d.key, what, reason, projects: d.scope === "org" ? "toute l'organisation" : d.path ?? d.instance ?? "", response: d.response, decision: d };
}

export default function CertQueue() {
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["cert-queue"], queryFn: () => api<Queue>("/cert/queue"), refetchInterval: 60_000 });
  const [filter, setFilter] = useState<Kind | "all">("all");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const act = useMutation({
    mutationFn: async (todo: { d: Decision; what: "accept" | "refuse" | "extend" | "revoke" }[]) => {
      for (const { d, what } of todo) {
        await (what === "revoke" ? api(`/decisions/${d.id}`, { method: "DELETE" })
          : api(`/decisions/${d.id}/${what}`, { method: "POST", body: JSON.stringify(what === "extend" ? { days: 90 } : {}) }));
      }
    },
    onSuccess: () => { setSelected(new Set()); client.invalidateQueries({ queryKey: ["cert-queue"] }); client.invalidateQueries({ queryKey: ["cert-summary"] }); },
  });
  if (q.isError) return <><h1 tabIndex={-1}>À arbitrer</h1><p className="error" role="alert">{(q.error as Error).message}</p></>;
  const data = q.data;
  const rows: Row[] = data ? [
    ...data.threats.map((x) => keyRow("threats", x)), ...data.proposals.map((d) => decisionRow("proposals", d)),
    ...data.lapsed.map((d) => decisionRow("lapsed", d)), ...data.expiring.map((d) => decisionRow("expiring", d)), ...data.contested.map((x) => keyRow("contested", x)),
  ] : [];
  const shown = rows.filter((r) => filter === "all" || r.kind === filter);
  const picked = rows.filter((r) => selected.has(r.id) && r.decision);
  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  return (
    <article>
      <header className="page-head">
        <h1 tabIndex={-1}>À arbitrer</h1>
        <p className="muted">Ce que la politique automatique ne tranche pas seule. Le reste suit KEV, EPSS, CERT-FR, les profils d'environnement et SSVC sans intervention.</p>
      </header>
      {q.isLoading && <Skeleton lines={8} label="Chargement de la file…" />}
      {data && (
        <>
          <div className="status-filter" role="group" aria-label="Motif">
            <button type="button" aria-pressed={filter === "all"} onClick={() => setFilter("all")}>Tout <span className="sf-count">{data.total}</span></button>
            {KINDS.map(([k, label]) => <button key={k} type="button" aria-pressed={filter === k} onClick={() => setFilter(k)}>{label} <span className="sf-count">{data.counts[k]}</span></button>)}
          </div>
          {picked.length > 0 && (
            <div className="cert-bulk" role="region" aria-label="Actions sur la sélection">
              <strong>{picked.length} sélectionnée{picked.length > 1 ? "s" : ""}</strong>
              {picked.some((r) => r.kind === "expiring") && <button type="button" className="secondary" disabled={act.isPending}
                onClick={() => act.mutate(picked.filter((r) => r.kind === "expiring").map((r) => ({ d: r.decision!, what: "extend" })))}>Prolonger de 90 jours</button>}
              {picked.some((r) => r.kind === "proposals") && <button type="button" className="primary" disabled={act.isPending}
                onClick={() => act.mutate(picked.filter((r) => r.kind === "proposals").map((r) => ({ d: r.decision!, what: "accept" })))}>Valider les propositions</button>}
              <button type="button" className="link" onClick={() => setSelected(new Set())}>Désélectionner</button>
            </div>
          )}
          {act.isError && <p className="error" role="alert">{(act.error as Error).message}</p>}
          <section className="card" aria-labelledby="queue-title">
            <h2 id="queue-title" className="sr-only">Sujets</h2>
            {shown.length === 0 ? <p className="muted">Rien à arbitrer{filter !== "all" ? " pour ce motif" : ""} : la politique s'applique.</p> : (
              <table className="vuln-table" aria-labelledby="queue-title">
                <thead><tr><th scope="col"><span className="sr-only">Sélection</span></th><th scope="col">CVE</th><th scope="col">Motif</th><th scope="col">Portée</th><th scope="col">Réponse</th><th scope="col"><span className="sr-only">Actions</span></th></tr></thead>
                <tbody>
                  {shown.map((r) => {
                    const [, label, tone] = KINDS.find(([k]) => k === r.kind)!;
                    return (
                      <tr key={r.id} className={selected.has(r.id) ? "selected" : undefined}>
                        <td>{r.decision && <input type="checkbox" checked={selected.has(r.id)} onChange={() => toggle(r.id)} aria-label={`Sélectionner ${r.key}`} />}</td>
                        <td><Link to={sheet(r.key)} className="vuln-id">{r.key}</Link>{r.what && <span className="muted small vuln-title">{r.what}</span>}</td>
                        <td><span className={`badge ${tone}`}>{label}</span><span className="small vuln-title">{r.reason}</span></td>
                        <td className="small">{r.projects}</td>
                        <td><Response r={r.response} /></td>
                        <td>
                          <div className="row-actions">
                            {r.kind === "proposals" && <>
                              <button type="button" className="secondary" disabled={act.isPending} onClick={() => act.mutate([{ d: r.decision!, what: "refuse" }])}>Refuser</button>
                              <button type="button" className="primary" disabled={act.isPending} onClick={() => act.mutate([{ d: r.decision!, what: "accept" }])}>Valider</button></>}
                            {r.kind === "expiring" && <>
                              <button type="button" className="secondary" disabled={act.isPending} onClick={() => act.mutate([{ d: r.decision!, what: "revoke" }])}>Lever</button>
                              <button type="button" className="primary" disabled={act.isPending} onClick={() => act.mutate([{ d: r.decision!, what: "extend" }])}>Prolonger 90 j</button></>}
                            {(r.kind === "threats" || r.kind === "contested" || r.kind === "lapsed") && <Link className="button-link" to={sheet(r.key)}>Décider</Link>}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </section>
          <p className="muted small">Valider une proposition d'équipe l'applique au nom de l'équipe et du CERT (quatre yeux). Une décision levée laisse de nouveau la politique s'appliquer.</p>
        </>
      )}
    </article>
  );
}
