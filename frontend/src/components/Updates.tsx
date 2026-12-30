// The updates that remove CVEs, the most urgent first: what a developer works through, with the commands to copy and the GitLab issue
// that says who is on it. The same table on the Vulnérabilités page, on a project and on a CVE's sheet.
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { api, ApiError, copyText, CveIssue, DtQuickWin, Recipe, safeHref } from "../api";
import { Snippet } from "./FixGuide";
import { Where } from "./GroupNav";
import { Help } from "./Help";
import { QueryError, Skeleton } from "./status";
import { Segmented } from "./TableTools";
import { Due, Response, SevTag } from "./Vulns";

/** « org.apache.logging.log4j:log4j-core », « github.com/acme/tool/v2 » → its name, then the group or path it is published under. */
const named = (component: string) => { const [, group = "", name = component] = /^(?:(.*?)[:/])?([^:/]+(?:\/v\d+)?)$/.exec(component) ?? []; return [name, group]; };
/** A project's name, with its group when another one beside it has the same name. */
const tail = (path: string, group = false) => path.split("/").slice(group ? -2 : -1).join("/");
/** The projects past those the server lists. */
const more = (w: DtQuickWin) => (w.project_count > w.projects.length ? `et ${w.project_count - w.projects.length} autres projets` : "");
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n > 1 ? many : one}`;

/** The updates of a scope, of one project (`project`) or of one CVE (`key`): the server sorts them, the most urgent first. */
export const useUpdates = (qs: URLSearchParams, enabled = true) =>
  useQuery({ queryKey: ["dt-updates", qs.toString()], enabled, queryFn: () => api<DtQuickWin[]>(`/dt/quickwins?${qs}`) });

/** Opens the issue with the person's own GitLab account; the first action of a session goes through GitLab, which asks them to authorise
 *  Periskope, then brings them back here. */
async function openIssue(instance: string, path: string, cve: string) {
  try {
    return await api<{ iid: number; url: string; existing: boolean }>(`/projects/${instance}/${path}/cve/${encodeURIComponent(cve)}/issue`, { method: "POST" });
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 428)) throw e;
    const login = await api<{ url: string }>(`/fixit/${encodeURIComponent(instance)}/login`, { method: "POST", body: JSON.stringify({ return_to: location.pathname + location.search }) });
    location.assign(login.url);
    return new Promise<never>(() => {});
  }
}
const refresh = (client: ReturnType<typeof useQueryClient>) => ["cve-sheet", "dt-updates", "tracking", "tracking-urgent"].forEach((k) => client.invalidateQueries({ queryKey: [k] }));

/** Who holds an issue, in a few words beside its link: « @carol », « fermée ». */
export const held = (i: CveIssue) => (i.state === "closed" ? "fermée" : i.assignees?.length ? i.assignees.map((a) => `@${a}`).join(", ") : "");

/** One issue for each project that has none: what a lead or the cyber cell hands out, in one go. */
function IssueAll({ rows }: { rows: DtQuickWin["projects"] }) {
  const client = useQueryClient();
  const all = useMutation({
    // One after the other: a refusal stops there, and says so; those already opened stay.
    mutationFn: async () => { for (const p of rows) await openIssue(p.instance!, p.path!, p.key); },
    onSettled: () => refresh(client),
  });
  if (rows.length < 2 && !all.isError) return null;
  return (
    <p><button type="button" className="secondary" disabled={all.isPending} onClick={() => { if (window.confirm(`Créer ${rows.length} issues confidentielles dans GitLab, une par projet, avec votre compte ?`)) all.mutate(); }}>
      {all.isPending ? "Création…" : `Créer les ${rows.length} issues manquantes`}</button>
      {all.isError && <span className="error small vuln-title" role="alert">{(all.error as Error).message}</span>}</p>
  );
}

/** The GitLab issue to fix CVEs in one project: its link once opened, else a button that opens it (confidential, due at the deadline,
 *  with the update and its commands). */
export function Issue({ cve, instance, path, made, can }: { cve: string; instance: string; path: string; made?: CveIssue | null; can: boolean }) {
  const client = useQueryClient();
  const link = useRef<HTMLAnchorElement>(null);
  const create = useMutation({
    mutationFn: () => openIssue(instance, path, cve),
    onSuccess: () => refresh(client),
  });
  // The button goes, its link takes the focus: the keyboard does not fall back to the top of the page.
  useEffect(() => { if (create.isSuccess) link.current?.focus(); }, [create.isSuccess]);
  const done = made ?? create.data;
  if (done) return <a ref={link} href={safeHref(done.url)} target="_blank" rel="noreferrer">Issue #{done.iid}<span className="sr-only"> (nouvel onglet)</span> ↗</a>;
  if (!can) return null;
  return (
    <>
      <button type="button" className="secondary" onClick={() => create.mutate()} disabled={create.isPending}>{create.isPending ? "Création…" : "Créer l'issue"}<span className="sr-only"> pour {path}</span></button>
      {create.isError && <span className="error small vuln-title" role="alert">{(create.error as Error).message}</span>}
    </>
  );
}

// The tool each registry's updates are made with, remembered: npm or pnpm, Maven or Gradle is a choice made once.
const toolKey = (first: string) => `periskope-tool-${first}`;
const remembered = (tools: string[]) => { try { const t = localStorage.getItem(toolKey(tools[0])); return t && tools.includes(t) ? t : tools[0]; } catch { return tools[0]; } };

/** The commands of one update: who brings the dependency, the change itself for each case, the merge request. */
function Steps({ w, r }: { w: DtQuickWin; r: Recipe }) {
  const [name] = named(w.component);
  const tools = r.tools.map((t) => t.tool);
  const [tool, setTool] = useState(() => remembered(tools));
  const pick = (t: string) => { setTool(t); try { localStorage.setItem(toolKey(tools[0]), t); } catch { /* storage blocked: this time only */ } };
  const t = r.tools.find((x) => x.tool === tool) ?? r.tools[0];
  return (
    <>
      {tools.length > 1 && <Segmented label="Votre outil" value={t.tool} onChange={pick} options={r.tools.map((x) => [x.tool, x.tool, x.hint] as const)} />}
      <ol>
        {t.who && <li><strong>Voir qui apporte {name}</strong><Snippet file="Terminal" code={t.who} about={`voir qui apporte ${name}`} />
          {t.cases.length > 1 && <p className="muted">Si votre projet la demande lui-même, vous la déclarez. Sinon, une autre dépendance l'apporte.</p>}</li>}
        <li><strong>{w.target ? `Passer en ${w.target}` : "Mettre à jour le paquet"}</strong>
          <div className="howto-cases">
            {t.cases.map((c) => <div key={c.when}><p>{c.when}</p><Snippet file={c.file} code={c.code} about={`${c.when}, ${c.file}`} />{c.then && <p>puis <code>{c.then}</code></p>}</div>)}
          </div>
          {/* Advisories name versions their registry may not hold: another ending (9.4.53.v2023…), or a fix sold to customers only. */}
          {w.target && <p className="muted">Votre dépôt de paquets n'a pas cette version ? Prenez la suivante de la même branche.</p>}</li>
        <li><strong>Ouvrir la merge request</strong>
          {!w.target && <p>Seulement si le Dockerfile a changé. Sinon, relancez le pipeline de la branche principale : il reconstruit et livre l'image.</p>}
          <Snippet file="Terminal" code={r.merge_request} about="ouvrir la merge request" />
          <p className="muted">Une fois la correction livrée, la CVE sort de cette liste dans l'heure qui suit l'envoi du nouveau SBOM à Dependency-Track.</p></li>
      </ol>
    </>
  );
}

/** What to do about one update, then its follow-up project by project. */
function HowTo({ w, alone }: { w: DtQuickWin; alone: boolean }) {
  const [name] = named(w.component);
  const followed = w.projects.filter((p) => p.instance && p.path && (p.issue || p.can_issue));
  const later = w.keys.filter((k) => !k.gone && k.fix === "fixed").map((k) => k.key);
  return (
    <div className="howto">
      {w.beyond && <p>La {w.target} corrige sans changer de version majeure. Pour {later.length > 3 ? `${later.length} autres CVE` : later.join(", ")}, il faut la <strong>{w.beyond}</strong> : une version majeure, à planifier avec des tests.</p>}
      {w.major && <p>La {w.target} est une <strong>version majeure</strong> : l'API peut changer. Lisez ses notes de version et passez vos tests avant de livrer.</p>}
      {w.recipe ? <Steps w={w} r={w.recipe} /> : w.target ? <p>Passez {name} en <strong>{w.target}</strong> avec votre gestionnaire de paquets.</p>
        : w.no_fix > 0 ? <p>Aucun correctif publié pour {name}. En attendant, coupez la fonction touchée ou protégez-la en amont, puis déclarez l'exception et son échéance dans le fichier VEX du dépôt <Help term="vex" label="VEX" />.</p>
        : <p>Dependency-Track ne connaît pas la version qui corrige {w.keys.length > 1 ? "ces CVE" : "cette CVE"} : l'avis de la NVD, sur la fiche de la CVE, la donne souvent.
          {w.latest && w.latest !== w.version && <> Dernière version publiée de {name} : <strong>{w.latest}</strong>.</>}</p>}
      {followed.length > 0 && (
        <div className="howto-issues">
          <h4>Suivre dans GitLab</h4>
          {followed.length > 1 && <p className="muted">Chaque projet a son délai : la ligne du haut montre le plus proche.</p>}
          <ul className="plain">
            {followed.map((p) => (
              <li key={`${p.instance}/${p.path}/${p.brick}`}>
                {!alone && <span><Link to={`/p/${p.instance}/${p.path}?vue=vulnerabilites`}>{p.path!.split("/").at(-1)}</Link><Where instance={p.instance} path={p.path} /></span>}
                {!alone && <span><Response r={p.response} /> {p.deadline_at && <Due at={Date.parse(p.deadline_at)} />}</span>}
                <span><Issue cve={p.key} instance={p.instance!} path={p.path!} made={p.issue} can={p.can_issue} />{p.issue && held(p.issue) && <span className="muted small"> {held(p.issue)}</span>}</span>
              </li>
            ))}
          </ul>
          {more(w) && <p className="muted">{more(w)}, moins urgents : choisissez un workspace ou un groupe pour les voir.</p>}
          <IssueAll rows={followed.filter((p) => !p.issue)} />
        </div>
      )}
    </div>
  );
}

/** One line per update. `alone`: every line is about the same project, whose column goes. `open`: the first line is unfolded. */
export function UpdatesTable({ list, alone = false, open = false, label = "Mises à jour" }: { list: DtQuickWin[]; alone?: boolean; open?: boolean; label?: string }) {
  const id = (w: DtQuickWin) => `${w.component}@${w.version}`;
  const [shown, setShown] = useState(() => new Set(open && list[0] ? [id(list[0])] : []));
  const flip = (k: string) => setShown((s) => { const n = new Set(s); if (!n.delete(k)) n.add(k); return n; });
  return (
    <table aria-label={label} className="vuln-table updates">
      <colgroup><col /><col className="w-urgency" /><col className="w-keys" />{!alone && <col className="w-projects" />}<col className="w-act" /></colgroup>
      <thead><tr><th scope="col">Mise à jour</th><th scope="col">Urgence</th><th scope="col">CVE corrigées</th>{!alone && <th scope="col">Projets</th>}<th scope="col"><span className="sr-only">Action</span></th></tr></thead>
      <tbody>
        {list.map((w) => {
          const k = id(w), [name, group] = named(w.component), unfolded = shown.has(k);
          return (
            <Fragment key={k}>
              <tr>
                <td className="cell-main"><strong>{name}</strong> <span className="update-to">{w.version}{w.target && <> → <strong>{w.target}</strong></>}</span>
                  {w.major && <> <span className="badge tone-warn" title="Change de version majeure : l'API peut changer, à tester avant de livrer">majeure</span></>}
                  <span className="muted small vuln-title">{[group, w.recipe?.tools.length === 1 && w.recipe.tools[0].tool].filter(Boolean).join(" · ")}{!w.target && !w.recipe && (w.no_fix > 0 ? "aucun correctif publié" : "version corrigée inconnue")}</span></td>
                <td><Response r={w.response} />{w.deadline_at && <span className="vuln-title small" title={w.projects.length > 1 ? "La première échéance parmi les projets" : undefined}><Due at={Date.parse(w.deadline_at)} /></span>}</td>
                <td><ul className="plain update-keys">
                  {w.keys.slice(0, 3).map((x) => <li key={x.key}><Link to={`/vulnerabilites/cve/${encodeURIComponent(x.key)}`} className="vuln-id">{x.key}</Link> <SevTag s={x.severity} />
                    {x.exploited && <span className="badge tone-fail kev">Exploitée</span>}{w.target && !x.gone && <span className="muted small">{x.fix === "no_fix" ? "sans correctif" : x.fix === "fixed" ? `demande la ${w.beyond}` : "correctif inconnu"}</span>}</li>)}
                  {w.keys.length > 3 && <li className="muted small">et {plural(w.keys.length - 3, "autre")}</li>}</ul></td>
                {!alone && <td className="small">{w.projects.slice(0, 3).map((p, i, all) => <span key={i} className="qw-project">{p.path ? <Link to={`/p/${p.instance}/${p.path}?vue=vulnerabilites`} title={p.path}>{tail(p.path, all.some((x) => x !== p && x.path && tail(x.path) === tail(p.path!)))}</Link> : p.brick}{p.issue && <span className="muted"> · issue #{p.issue.iid}{held(p.issue) && ` ${held(p.issue)}`}</span>}</span>)}
                  {w.project_count > 3 && <span className="muted">et {plural(w.project_count - 3, "autre")}</span>}</td>}
                <td className="update-act"><button type="button" className="fix-toggle" aria-expanded={unfolded} aria-controls={unfolded ? `maj-${k}` : undefined} onClick={() => flip(k)}>{w.target || w.recipe ? "Comment corriger" : "Que faire ?"}<span className="sr-only"> : {name}</span></button></td>
              </tr>
              {unfolded && <tr className="act-detail" id={`maj-${k}`}><td colSpan={alone ? 4 : 5}><HowTo w={w} alone={alone} /></td></tr>}
            </Fragment>
          );
        })}
      </tbody>
    </table>
  );
}

/** The update that fixes a CVE in one line, beside its projects, and the way to its commands. */
export function FixLine({ cve, scope }: { cve: string; scope: URLSearchParams }) {
  const q = useUpdates(new URLSearchParams([...scope, ["key", cve]]));
  if (q.isError) return <QueryError q={q} />;
  if (!q.data?.length) return null;
  const known = q.data.filter((w) => w.target);
  return (
    <p className="fix-line">{known.length ? known.map((w) => <span key={w.component}><strong>{named(w.component)[0]}</strong> {w.version} → <strong>{w.target}</strong></span>) : <span>Version corrigée inconnue</span>}
      <Link className="btn-ink" to={`/vulnerabilites/cve/${encodeURIComponent(cve)}`}>Comment corriger</Link></p>
  );
}

/** The most urgent updates of a scope, on the dashboard: what to do now, one click from the commands. */
export function UpdatesCard({ qs }: { qs: URLSearchParams }) {
  const q = useUpdates(qs);
  if (q.isError) return <QueryError q={q} />;
  if (q.data?.length === 0) return null;
  return (
    <section className="card now" aria-labelledby="now-title">
      <h2 id="now-title">À corriger maintenant</h2>
      <p className="card-sub">Les mises à jour les plus urgentes, avec les commandes à copier.</p>
      {!q.data ? <Skeleton lines={7} label="Chargement des mises à jour…" /> : <>
        <UpdatesTable list={q.data.slice(0, 3)} label="Mises à jour les plus urgentes" />
        {q.data.length > 3 && <p className="now-all"><Link to={`/vulnerabilites?${new URLSearchParams([["vue", "corriger"], ...qs])}`}>Voir les {q.data.length} mises à jour</Link></p>}
      </>}
    </section>
  );
}

/** « À corriger », the first view of the Vulnérabilités page: every update of the scope, searchable, copied as a GitLab checklist.
 *  `read`: Dependency-Track has been read at least once; before that, an empty list says nothing. `find`: the search, kept in the address. */
export function UpdatesView({ qs, read, find, setFind }: { qs: URLSearchParams; read: boolean; find: string; setFind: (v: string) => void }) {
  const q = useUpdates(qs);
  const [said, setSaid] = useState("");
  if (q.isError) return <QueryError q={q} />;
  if (!q.data) return <Skeleton lines={8} label="Chargement des mises à jour…" />;
  const needle = find.trim().toLowerCase();
  const list = q.data.filter((w) => !needle || [w.component, ...w.keys.map((k) => k.key), ...w.projects.map((p) => p.path ?? p.brick)].some((x) => x.toLowerCase().includes(needle)));
  // A CVE one of these updates leaves behind is not one less.
  const keys = list.flatMap((w) => w.keys), left = new Set(keys.filter((k) => !k.gone).map((k) => k.key));
  const cves = new Set(keys.map((k) => k.key).filter((k) => !left.has(k))).size;
  const copy = () => {
    const due = (at: string | null) => (at ? `, ${Date.parse(at) < Date.now() ? "échue" : "avant"} le ${new Date(at).toLocaleDateString("fr-FR")}` : "");
    // A box per project under its update: each has its own deadline and its own merge request.
    const md = list.map((w) => [`- [ ] ${named(w.component)[0]} ${w.version}${w.target ? ` → ${w.target}` : ""} (${w.keys.filter((k) => k.gone || !w.target).map((k) => k.key).join(", ")})`,
      ...w.projects.map((p) => `  - [ ] ${p.path ?? p.brick}${due(p.deadline_at)}`), ...(more(w) ? [`  - ${more(w)}`] : [])].join("\n")).join("\n");
    copyText(md).then(() => setSaid("Liste copiée : collez-la dans une issue GitLab."), () => setSaid("Copie refusée par le navigateur."));
  };
  return (
    <section className="card" aria-labelledby="updates-title">
      <h2 id="updates-title">{list.length ? `${plural(list.length, "mise")} à jour, ${plural(cves, "CVE", "CVE")} en moins` : q.data.length ? "Aucune mise à jour trouvée" : read ? "Rien à mettre à jour" : "Rien n'a encore été lu"}</h2>
      <p className="card-sub">La plus urgente d'abord. La version proposée corrige en une fois tout ce qui peut l'être sans changer de version majeure ; une majeure n'est proposée que si rien d'autre ne corrige.</p>
      {!read && q.data.length === 0 ? <p className="muted">Les mises à jour apparaîtront après la première lecture de Dependency-Track.</p> : q.data.length === 0 ? <p className="muted">Dependency-Track ne voit aucune CVE ouverte sur vos dépendances et vos images. Les failles du code et les secrets sont dans « Par CVE ».</p> : <>
        <div className="todo-tools">
          <label className="search"><span>Dépendance, CVE ou projet</span>
            <input type="search" autoComplete="off" spellCheck={false} placeholder="log4j, CVE-2021-44228…" value={find} onChange={(e) => { setFind(e.target.value); setSaid(""); }} /></label>
          {list.length > 0 && <button type="button" className="secondary" onClick={copy}>Copier en liste de tâches</button>}
          <span className="muted small" role="status">{said || (needle && plural(list.length, "ligne"))}</span>
        </div>
        {list.length === 0 ? <p className="muted">Aucune mise à jour ne correspond à « {find} ». <button type="button" className="link" onClick={() => setFind("")}>Effacer la recherche</button></p> : <UpdatesTable list={list} />}
        {q.data.length === 100 && <p className="muted small">Les 100 plus urgentes : choisissez un workspace ou un environnement pour voir les autres.</p>}
      </>}
    </section>
  );
}
