// Scope: retain or exclude checks and activities, with a reason, one by one or in bulk after filtering. Shows inherited decisions.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { api, Check, meQuery, ScopeRow } from "../api";
import { QueryError, when } from "../components/status";
import Select from "../components/Select";
import { practice } from "../labels";

type Where = { instance?: string; project?: string };
// The levels as the API names them, and as the screens do.
const LEVEL: Record<string, string> = { organisation: "tous les workspaces", instance: "workspace", projet: "projet" };
const qs = (w: Where) => new URLSearchParams(Object.entries(w).filter(([, v]) => v) as [string, string][]).toString();

export function ScopeEditor({ where, canEdit }: { where: Where; canEdit: boolean }) {
  const client = useQueryClient();
  const key = ["scope", qs(where)];
  const rows = useQuery({ queryKey: key, queryFn: () => api<ScopeRow[]>(`/scope?${qs(where)}`) });
  const checks = useQuery({ queryKey: ["checks"], queryFn: () => api<Check[]>("/checks"), staleTime: Infinity });
  const [filter, setFilter] = useState({ q: "", target: "all", decision: "all" });
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [reason, setReason] = useState("");
  const titles = useMemo(() => Object.fromEntries((checks.data ?? []).map((c) => [c.id, c.title])), [checks.data]);
  const here = where.project ? "projet" : where.instance ? "instance" : "organisation";

  const save = useMutation({
    mutationFn: (body: { decision: "retained" | "excluded"; ids: string[] }) =>
      // A reason is asked to exclude; retaining again records a default one.
      api(`/scope`, { method: "PUT", body: JSON.stringify({ ...where, items: body.ids.map((k) => {
        const [target, ...id] = k.split(":");
        return { target, target_id: id.join(":"), decision: body.decision, reason: reason.trim() || "retenue à nouveau" };
      }) }) }),
    onSuccess: () => {
      setSelected(new Set()); setReason("");
      for (const key of ["scope", "project", "checks", "roadmap"]) client.invalidateQueries({ queryKey: [key] });
    },
  });
  const withdraw = useMutation({
    mutationFn: (r: ScopeRow) => api(`/scope/${encodeURIComponent(r.target_id)}?${qs({ ...where, target: r.target } as Where)}`, { method: "DELETE" }),
    onSuccess: () => { for (const key of ["scope", "project", "checks", "roadmap"]) client.invalidateQueries({ queryKey: [key] }); },
  });

  const visible = (rows.data ?? []).filter((r) =>
    (filter.target === "all" || r.target === filter.target) && (filter.decision === "all" || r.decision === filter.decision) &&
    (!filter.q || `${r.target_id} ${titles[r.target_id] ?? ""}`.toLowerCase().includes(filter.q.toLowerCase())))
    // The few exclusions first: they are the decisions, the rest is the default.
    .sort((a, b) => Number(b.decision === "excluded") - Number(a.decision === "excluded"));
  const k = (r: ScopeRow) => `${r.target}:${r.target_id}`;
  const allSelected = visible.length > 0 && visible.every((r) => selected.has(k(r)));
  // Only what the filter shows is acted on: a selection hidden by a later filter never changes silently.
  const acting = [...selected].filter((s) => visible.some((r) => k(r) === s));
  const hidden = selected.size - acting.length;

  return (
    <section aria-label="Cadrage du périmètre">
      <form className="filters" role="search" onSubmit={(e) => e.preventDefault()}>
        <label className="search"><span>Preuve ou pratique</span>
          <input type="search" autoComplete="off" spellCheck={false} placeholder="sast, secrets…" value={filter.q} onChange={(e) => setFilter({ ...filter, q: e.target.value })} />
        </label>
        <Select label="Type" value={filter.target} onChange={(target) => setFilter({ ...filter, target })}
          options={[["all", "tous"], ["check", "preuves"], ["activity", "pratiques"]]} />
        <Select label="Décision" value={filter.decision} onChange={(decision) => setFilter({ ...filter, decision })}
          options={[["all", "toutes"], ["retained", "retenues"], ["excluded", "écartées"]]} />
      </form>

      {canEdit && selected.size > 0 && (
        <div className="bulk" role="region" aria-label="Décision en masse">
          <strong>{acting.length} sélection{acting.length > 1 ? "s" : ""}{hidden > 0 && <span className="muted"> (et {hidden} masquée{hidden > 1 ? "s" : ""} par le filtre, non concernée{hidden > 1 ? "s" : ""})</span>}</strong>
          <label>Motif <input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Pourquoi écarter" required aria-describedby="bulk-reason-help" /></label>
          <button type="button" className="primary" disabled={reason.trim().length < 3 || save.isPending || !acting.length} onClick={() => {
            // A bulk exclusion leaves every project's score at once and is undone line by line: asked once more.
            if (window.confirm(`Écarter ${acting.length} élément${acting.length > 1 ? "s" : ""} ${where.project ? "pour ce projet" : where.instance ? "pour tout le workspace" : "pour tous les workspaces"} ? ${acting.length > 1 ? "Ils sortent" : "Il sort"} ${where.project ? "de son score" : "du score de tous les projets concernés"}.`)) save.mutate({ decision: "excluded", ids: acting });
          }}>Écarter</button>
          <button type="button" className="secondary" disabled={save.isPending || !acting.length} onClick={() => save.mutate({ decision: "retained", ids: acting })}>Retenir</button>
          {reason.trim().length < 3 && <span id="bulk-reason-help" className="muted small">Écarter demande un motif (3 caractères au moins), lu par les équipes.</span>}
          {save.error && <span className="error" role="alert">{(save.error as Error).message}</span>}
        </div>
      )}

      {withdraw.error && <p className="error" role="alert">{(withdraw.error as Error).message}</p>}
      {rows.isError && <QueryError q={rows} />}
      {rows.isLoading && <p className="page-status" role="status">Chargement…</p>}
      {rows.data && !visible.length && <p className="empty">Aucune preuve ni pratique ne correspond au filtre.</p>}
      {visible.length > 0 && <div className="table-scroll"><table aria-label="Preuves et pratiques">
        <thead>
          <tr>
            {canEdit && <th scope="col"><label className="cell-check"><input type="checkbox" aria-label="Tout sélectionner" checked={allSelected}
              onChange={(e) => setSelected(e.target.checked ? new Set(visible.map(k)) : new Set())} /></label></th>}
            <th scope="col">Cible</th><th scope="col">Décision</th><th scope="col">Motif</th><th scope="col">Origine</th>
          </tr>
        </thead>
        <tbody>
          {visible.map((r) => (
            <tr key={k(r)}>
              {canEdit && <td><label className="cell-check"><input type="checkbox" aria-label={`Sélectionner ${r.target_id}`} checked={selected.has(k(r))}
                onChange={(e) => { const s = new Set(selected); if (e.target.checked) s.add(k(r)); else s.delete(k(r)); setSelected(s); }} /></label></td>}
              <td>
                {r.target === "check" ? <>{titles[r.target_id]}<br /><span className="mono small muted">{r.target_id}</span></> : <span title={r.target_id}>{practice(r.target_id)}</span>}
                <span className="muted small"> · {r.target === "check" ? "preuve" : "pratique"}</span>
              </td>
              <td><span className={`badge ${r.decision === "excluded" ? "tone-not_applicable" : "tone-pass"}`}>{r.decision === "excluded" ? "Écartée" : "Retenue"}</span></td>
              <td>{r.reason ?? <span className="muted">—</span>}</td>
              <td className="small">
                {r.level === "défaut" ? null : <>
                  {r.inherited ? `héritée (${LEVEL[r.level] ?? r.level})` : LEVEL[r.level] ?? r.level}{r.author && <span className="muted"> · {r.author}{r.updated_at && `, ${when(r.updated_at)}`}</span>}
                </>}
                {canEdit && !r.inherited && r.level === here && <> <button type="button" className="link" aria-label={`Retirer la décision sur ${r.target_id}`} disabled={withdraw.isPending} onClick={() => { if (window.confirm(`Retirer la décision sur ${r.target_id} ? Le réglage hérité s'appliquera de nouveau.`)) withdraw.mutate(r); }}>retirer</button></>}
              </td>
            </tr>
          ))}
        </tbody>
      </table></div>}
    </section>
  );
}

export default function ScopePage() {
  const me = useQuery(meQuery);
  const instances = useQuery({ queryKey: ["instances"], queryFn: () => api<{ slug: string; name: string }[]>("/instances") });
  const [instance, setInstance] = useState("");
  return (
    <section aria-labelledby="scope-title">
      <header className="page-head banner">
        <h1 id="scope-title" tabIndex={-1}>Cadrage</h1>
        <p className="muted">Une preuve ou une pratique écartée sort du score, de la couverture et du plan. La décision la plus précise l'emporte : projet, puis workspace, puis tous les workspaces. Les analyses passées ne changent pas.{!me.data?.admin && " Lecture seule : seuls les administrateurs décident ici."}</p>
      </header>
      <Select label="Niveau" value={instance} onChange={setInstance}
        options={[["", "Tous les workspaces"], ...(instances.data ?? []).map((i) => [i.slug, `Workspace ${i.name}`] as const)]} />
      <ScopeEditor key={instance} where={{ instance: instance || undefined }} canEdit={!!me.data?.admin} />
    </section>
  );
}
