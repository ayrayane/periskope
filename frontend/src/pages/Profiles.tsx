// Environment profiles, kept by the cyber cell (the auditor reads them): a kind of environment described once (exposure, SSO, data, criticality), assigned to GitLab
// groups or projects; Periskope scores every CVE of those projects in it (CVSS environmental metrics). Changing a profile moves every
// project that uses it, which is what an infrastructure change needs.
import { Segmented } from "../components/TableTools";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FormEvent, useEffect, useMemo, useState } from "react";
import { api, ApiError, Criticality, DataKind, EnvProfile, Exposure, meQuery, Profiles as Data } from "../api";
import { CRITICALITY, DATA, day, EXPOSURE, profileSummary } from "../cert";
import { useScopeData } from "../components/GroupNav";
import Select from "../components/Select";
import { QueryError, Skeleton, useUnsaved } from "../components/status";

type Values = Pick<EnvProfile, "name" | "exposure" | "sso" | "data" | "criticality">;
const BLANK: Values = { name: "", exposure: "internet", sso: false, data: "sensitive", criticality: "high" };
interface Impact { lower: number; higher: number; projects: number }

const impactText = (i: Impact) => !i.lower && !i.higher ? "Aucune sévérité ne change."
  : `${i.projects} projet${i.projects > 1 ? "s" : ""} : ${[i.lower && `${i.lower} CVE ${i.lower > 1 ? "baissent" : "baisse"}`,
    i.higher && `${i.higher} CVE ${i.higher > 1 ? "montent" : "monte"}`].filter(Boolean).join(", ")} de sévérité.`;

/** The profile of a group or project: its own, else its nearest group's, else the default. */
function resolve(instance: string, path: string, own: Map<string, number>, fallback: number) {
  const parts = path.split("/");
  for (let n = parts.length; n > 0; n--) {
    const hit = own.get(`${instance}:${parts.slice(0, n).join("/")}`);
    if (hit != null) return { id: hit, from: n === parts.length ? null : parts.slice(0, n).join("/") };
  }
  return { id: fallback, from: undefined };
}

export default function Profiles() {
  const { instances: scope } = useScopeData();
  const client = useQueryClient();
  const q = useQuery({ queryKey: ["profiles"], queryFn: () => api<Data>("/profiles") });
  const me = useQuery(meQuery);
  // The auditor reads profiles, assignments and history; only the cyber cell and admins change them.
  const readOnly = !(me.data?.cert || me.data?.admin);
  const [sel, setSel] = useState<number | "new" | null>(null);
  const [filter, setFilter] = useState("");
  const [instance, setInstance] = useState("");
  const [project, setProject] = useState({ path: "", profile: "" });
  const [previewError, setPreviewError] = useState<string | null>(null);
  const refresh = () => { for (const k of ["profiles", "vulns", "cve-context", "cve-sheet", "profile-history"]) client.invalidateQueries({ queryKey: [k] }); };
  const assign = useMutation({
    mutationFn: (body: { instance: string; path: string; kind: "group" | "project"; profile_id: number | null }) =>
      api("/profile-assignments", { method: "PUT", body: JSON.stringify(body) }),
    onSuccess: refresh,
  });
  const data = q.data;
  const own = useMemo(() => new Map((data?.assignments ?? []).map((a) => [`${a.instance}:${a.path}`, a.profile_id])), [data]);
  if (q.isError) return <><h1 tabIndex={-1}>Profils d'exposition</h1>{(q.error as ApiError).status === 404
    ? <p className="error" role="alert">Cet espace est réservé à la cellule cyber, aux auditeurs et aux administrateurs de Periskope.</p> : <QueryError q={q} />}</>;
  if (!data) return <Skeleton lines={8} label="Chargement des profils…" />;
  const byId = new Map(data.profiles.map((p) => [p.id, p]));
  const current = sel === "new" ? null : byId.get(sel ?? data.profiles.find((p) => !p.is_default)?.id ?? data.default) ?? null;

  const change = async (instance: string, path: string, kind: "group" | "project", value: string) => {
    const body = { instance, path, kind, profile_id: value ? Number(value) : null };
    // Before saving, what it would do: a profile touches every CVE of the projects under it. No estimate, no change.
    setPreviewError(null);
    let impact: Impact;
    try {
      impact = await api<Impact>("/profiles/preview", { method: "POST", body: JSON.stringify({ assignment: body }) });
    } catch (e) {
      setPreviewError(`${path} : rien n'a été appliqué, l'effet du profil n'a pas pu être estimé (${(e as Error).message}).`);
      return;
    }
    if ((impact.lower || impact.higher) && !confirm(`${path} : ${impactText(impact)} Appliquer ?`)) return;
    assign.mutate(body);
  };
  const instances = [...new Set(data.groups.map((g) => g.instance))];
  const shownInstance = instances.includes(instance) ? instance : instances[0] ?? "";
  const groups = data.groups.filter((g) => g.instance === shownInstance && (!filter || g.path.toLowerCase().includes(filter.toLowerCase())));
  const projects = data.assignments.filter((a) => a.kind === "project" && a.instance === shownInstance);
  return (
    <article className="profiles">
      <header className="page-head banner">
        <h1 tabIndex={-1}>Profils d'exposition</h1>
        <p className="muted">Un profil décrit un type d'environnement une fois. On l'affecte à des groupes GitLab ou à des projets, et Periskope recalcule avec lui
          le score CVSS environnemental de leurs CVE. Modifier un profil met à jour toutes les applications qui l'utilisent.
          {readOnly && me.data && " Lecture seule : seule la cellule cyber les modifie."}</p>
      </header>

      <div className="cert-split">
        <div className="cert-col">
          <section aria-labelledby="catalog-title">
            <div className="section-head">
              <h2 id="catalog-title">Catalogue</h2>
              {!readOnly && <button type="button" className="btn-soft" onClick={() => setSel("new")}>Créer un profil</button>}
            </div>
            <div className="profile-cards">
              {data.profiles.map((p) => (
                <button key={p.id} type="button" className={`profile-card${current?.id === p.id ? " on" : ""}`} aria-pressed={current?.id === p.id} onClick={() => setSel(p.id)}>
                  <span className="profile-card-head"><strong>{p.name}</strong>
                    {p.is_default && <span className="badge tone-muted">par défaut</span>}{p.stale && <span className="badge tone-warn">à revoir</span>}</span>
                  <span className="small">{profileSummary(p)}</span>
                  <span className="muted small">{p.is_default ? `Tout ce qui n'a pas de profil · ${p.projects} projet${p.projects > 1 ? "s" : ""}`
                    : `${p.groups} groupe${p.groups > 1 ? "s" : ""} · ${p.projects} projet${p.projects > 1 ? "s" : ""} au total`}</span>
                </button>
              ))}
            </div>
          </section>

          <section className="card" aria-labelledby="assign-title">
            <h2 id="assign-title">Affectation</h2>
            <p className="card-sub">Le profil d'un groupe vaut pour ses sous-groupes et ses projets ; celui d'un projet l'emporte</p>
            <div className="row-actions">
              {instances.length > 1 && <Select label="Workspace" hideLabel value={shownInstance} options={instances.map((i) => [i, scope.find((x) => x.slug === i)?.name ?? i] as const)} onChange={setInstance} />}
              <label className="search"><span>Groupe</span>
                <input type="search" autoComplete="off" spellCheck={false} placeholder="plateforme, data…" value={filter} onChange={(e) => setFilter(e.target.value)} /></label>
            </div>
            <table className="vuln-table" aria-labelledby="assign-title">
              <thead><tr><th scope="col">Groupe</th><th scope="col">Profil</th><th scope="col">S'applique</th></tr></thead>
              <tbody>
                {groups.slice(0, 300).map((g) => {
                  const mine = own.get(`${g.instance}:${g.path}`);
                  const eff = resolve(g.instance, g.path, own, data.default);
                  return (
                    <tr key={`${g.instance}:${g.path}`}>
                      <td><span className="mono small" style={{ paddingLeft: `${(g.path.split("/").length - 1) * 16}px` }}>{g.path}</span></td>
                      <td><Select label={`Profil de ${g.path}`} hideLabel value={String(mine ?? "")} disabled={readOnly || assign.isPending}
                        options={[["", g.path.includes("/") ? "Hériter du groupe parent" : "Aucun : profil par défaut"] as const,
                          ...data.profiles.filter((p) => !p.is_default).map((p) => [String(p.id), p.name] as const)]}
                        onChange={(v) => change(g.instance, g.path, "group", v)} /></td>
                      <td className={`small ${eff.from === undefined ? "warn-text" : "muted"}`}>{byId.get(eff.id)?.name}{eff.from ? ` (hérité de ${eff.from})` : eff.from === undefined ? " (par défaut)" : ""}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {groups.length > 300 && <p className="muted small">{groups.length - 300} autres : filtrez pour les voir.</p>}
            <h3 className="vulns-sub">Projets de {scope.find((x) => x.slug === shownInstance)?.name ?? shownInstance} avec leur propre profil</h3>
            {projects.length === 0 ? <p className="muted small">Aucun : chaque projet suit son groupe.</p> : (
              <ul className="plain">{projects.map((a) => (
                <li key={`${a.instance}:${a.path}`} className="row-actions"><span className="mono small">{a.path}</span> <strong className="small">{byId.get(a.profile_id)?.name}</strong>
                  {!readOnly && <button type="button" className="link small" onClick={() => change(a.instance, a.path, "project", "")}>Revenir au profil du groupe</button>}</li>))}</ul>
            )}
            {!readOnly && <form className="row-actions" onSubmit={(e) => { e.preventDefault(); if (project.path && project.profile) change(shownInstance, project.path.trim(), "project", project.profile); }}>
              <label className="search"><span>Chemin du projet</span>
                <input autoComplete="off" spellCheck={false} placeholder="plateforme/portail" value={project.path} onChange={(e) => setProject({ ...project, path: e.target.value })} /></label>
              {/* The default too: a project of a group with another profile can come back to the prudent one. */}
              <Select label="Profil du projet" hideLabel value={project.profile} onChange={(profile) => setProject({ ...project, profile })}
                options={[["", "Choisir un profil"] as const, ...data.profiles.map((p) => [String(p.id), `${p.name}${p.is_default ? " (par défaut)" : ""}`] as const)]} />
              <button type="submit" className="secondary" disabled={!project.path || !project.profile}>Donner un profil propre</button>
            </form>}
            {previewError && <p className="error" role="alert">{previewError}</p>}
            {assign.isError && <p className="error" role="alert">{(assign.error as Error).message}</p>}
          </section>
        </div>
        <Editor key={sel === "new" ? "new" : current?.id ?? "none"} profile={current} readOnly={readOnly} onSaved={(id) => { setSel(id); refresh(); }} />
      </div>
    </article>
  );
}

function Editor({ profile, readOnly, onSaved }: { profile: EnvProfile | null; readOnly: boolean; onSaved: (id: number | null) => void }) {
  const [v, setV] = useState<Values>(profile ? { name: profile.name, exposure: profile.exposure, sso: profile.sso, data: profile.data, criticality: profile.criticality } : BLANK);
  const [reason, setReason] = useState("");
  const [impact, setImpact] = useState<Impact | null>(null);
  const dirty = !profile || (["name", "exposure", "sso", "data", "criticality"] as const).some((k) => v[k] !== profile[k]);
  useUnsaved(!readOnly && (profile ? dirty : !!v.name.trim()));
  useEffect(() => {
    if (!profile || !dirty) { setImpact(null); return; }
    const t = setTimeout(() => {
      api<Impact>("/profiles/preview", { method: "POST", body: JSON.stringify({ id: profile.id, values: { ...v, reason: "aperçu" } }) }).then(setImpact, () => setImpact(null));
    }, 300);
    return () => clearTimeout(t);
  }, [v, profile, dirty]);
  const history = useQuery({ queryKey: ["profile-history", profile?.id], enabled: !!profile,
    queryFn: () => api<{ at: string; actor: string; action: string; after: { reason?: string } | null }[]>(`/profiles/${profile!.id}/history`) });
  const save = useMutation({
    mutationFn: () => api<EnvProfile>(profile ? `/profiles/${profile.id}` : "/profiles", { method: profile ? "PUT" : "POST", body: JSON.stringify({ ...v, name: v.name.trim(), reason: reason.trim() }) }),
    onSuccess: (p) => { setReason(""); onSaved(p.id); },
  });
  const remove = useMutation({ mutationFn: () => api(`/profiles/${profile!.id}`, { method: "DELETE" }), onSuccess: () => onSaved(null) });
  const missing = !dirty ? "Aucun changement." : !v.name.trim() ? "Le nom est obligatoire." : !reason.trim() ? "La raison est obligatoire." : "";
  const submit = (e: FormEvent) => { e.preventDefault(); if (!missing) save.mutate(); };
  const choice = <K extends Exposure | DataKind | Criticality>(field: "exposure" | "data" | "criticality", list: [K, string, string][], legend: string) => (
    <fieldset>
      <legend>{legend}</legend>
      <Segmented label={legend} value={v[field] as K} onChange={(k) => setV({ ...v, [field]: k })} options={list} />
    </fieldset>
  );
  return (
    <section className="card cert-form" aria-labelledby="editor-title">
      <h2 id="editor-title">{profile ? (profile.is_default ? "Profil par défaut" : "Profil") : "Nouveau profil"}</h2>
      {profile?.is_default && <p className="card-sub">S'applique à tout ce qui n'a pas de profil : gardez-le prudent, pour que rien d'oublié ne soit sous-évalué</p>}
      <form onSubmit={submit}>
        <fieldset className="bare" disabled={readOnly}>
        <label className="cert-field">Nom<input value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} maxLength={80} /></label>
        {choice("exposure", EXPOSURE, "Exposition (MAV)")}
        <fieldset>
          <legend>Accès derrière le SSO (MPR)</legend>
          <Segmented label="Accès derrière le SSO" value={v.sso} onChange={(k) => setV({ ...v, sso: k })} options={[[true, "Oui"], [false, "Non"]] as const} />
        </fieldset>
        {choice("data", DATA, "Données traitées (CR)")}
        {choice("criticality", CRITICALITY, "Criticité métier (IR, AR)")}
        </fieldset>
        {profile && <p className="small cert-impact" role="status">{dirty ? (impact ? impactText(impact) : "Calcul de l'effet…") : `Utilisé par ${profile.projects} projet${profile.projects > 1 ? "s" : ""}.`}</p>}
        {!readOnly && <><label className="cert-field">Raison du changement
          <textarea rows={2} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Ex. : passage derrière le VPN de toutes les applications internes" /></label>
        <div className="row-actions">
          <button type="submit" className="primary" disabled={!!missing || save.isPending}>{profile ? "Enregistrer le profil" : "Créer le profil"}</button>
          {profile && !profile.is_default && <button type="button" className="secondary" disabled={remove.isPending}
            onClick={() => confirm(`Supprimer le profil « ${profile.name} » ? Ses groupes et projets reprendront le profil de leur parent.`) && remove.mutate()}>Supprimer</button>}
          {missing && <span className="muted small">{missing}</span>}
        </div></>}
        {(save.isError || remove.isError) && <p className="error" role="alert">{((save.error ?? remove.error) as Error).message}</p>}
      </form>
      {profile && (
        <div className="cert-history">
          <h3 className="vulns-sub">Historique</h3>
          <p className="muted small">Revu le {day(profile.reviewed_at)}{profile.reviewed_by ? ` par ${profile.reviewed_by}` : ""}.</p>
          {history.isLoading ? <Skeleton lines={2} label="Chargement de l'historique…" /> : history.data?.length ? <ul className="plain small">{history.data.map((h, i) => (
            <li key={i}><span className="muted">{day(h.at)} · {h.actor} ·</span> {h.action === "profile.create" ? "créé" : h.action === "profile.update" ? "modifié" : h.action}{h.after?.reason ? ` : « ${h.after.reason} »` : ""}</li>))}</ul>
            : <p className="muted small">Aucun changement enregistré.</p>}
        </div>
      )}
    </section>
  );
}
