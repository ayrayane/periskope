// « Où est utilisé ce composant ? »: the first question when a flaw is announced, before any CVE names it. Answered from the SBOM of every
// version that runs; what an absence does not prove is said beside it.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { api, ApiError, ComponentUse } from "../api";
import { Where } from "./GroupNav";
import { Help } from "./Help";
import { QueryError, Skeleton } from "./status";

const n = (x: number) => x.toLocaleString("fr-FR");
const plural = (x: number, one: string, many = `${one}s`) => `${n(x)} ${x > 1 ? many : one}`;
/** « org.apache.logging.log4j:log4j-core » → its name, then the group it is published under. */
const named = (c: string) => { const i = c.lastIndexOf(":"); return i < 0 ? [c, ""] : [c.slice(i + 1), c.slice(0, i)]; };

export default function ComponentSearch({ qs, asked, find, setFind }: { qs: URLSearchParams; asked: string; find: string; setFind: (v: string) => void }) {
  const q = useQuery({
    queryKey: ["dt-components", asked, qs.toString()], enabled: asked.trim().length > 1, placeholderData: keepPreviousData,
    queryFn: () => api<ComponentUse>(`/dt/components?${new URLSearchParams([...qs, ["q", asked]])}`),
  });
  const r = asked.trim().length > 1 ? q.data : undefined;
  return (
    <section className="card" aria-labelledby="parts-title">
      <h2 id="parts-title">Où est utilisé ce composant ?</h2>
      <p className="card-sub">Une faille est annoncée ? Cherchez le composant touché : Periskope dit où il tourne d'après les SBOM <Help term="sbom" label="SBOM" />, avant même qu'une CVE soit publiée.</p>
      <form className="todo-tools" role="search" onSubmit={(e) => e.preventDefault()}>
        <label className="search"><span>Composant, avec ou sans version</span>
          <input type="search" autoComplete="off" spellCheck={false} placeholder="log4j-core, openssl 3.0…" value={find} onChange={(e) => setFind(e.target.value)} /></label>
      </form>
      {/* A name too common is an answer to give, not a failure of the server. */}
      {q.isError && asked.trim().length > 1 && (q.error instanceof ApiError && q.error.status === 422 ? <p className="muted">{q.error.message[0].toUpperCase() + q.error.message.slice(1)}.</p> : <QueryError q={q} />)}
      {!r && q.isFetching && <Skeleton lines={5} label="Recherche du composant…" />}
      {r && !q.isError && (
        <div aria-busy={q.isPlaceholderData || undefined}>
          <p className="parts-answer" role="status">{r.count > 0
            ? <><span className="badge tone-warn">Oui</span> <strong>« {asked} » est utilisé dans {plural(r.projects, "projet")}</strong>, {plural(r.count, "version")} de composant{r.count > 1 ? "s" : ""}.</>
            : r.read > 0 ? <><span className="badge tone-pass">Non</span> <strong>Aucune des {n(r.read)} versions en service lues ne contient « {asked} ».</strong></>
            : <><span className="badge tone-muted">On ne sait pas</span> <strong>Aucune liste de composants n'a encore été lue dans ce périmètre.</strong></>}</p>
          {r.blind > 0 && <p className="notice"><strong>{plural(r.blind, "projet")} sans SBOM lu :</strong> pour {r.blind > 1 ? "eux" : "lui"}, on ne sait pas. Demandez à {r.blind > 1 ? "ces équipes" : "cette équipe"} de vérifier.{" "}
            <Link to={`/vulnerabilites?${new URLSearchParams([["vue", "cve"], ["couverture", "blind"], ...qs])}`}>Voir les projets sans SBOM</Link></p>}
          {r.count > 0 && (
            <table className="vuln-table parts-table" aria-label="Versions du composant et projets qui l'utilisent">
              <thead><tr><th scope="col">Composant</th><th scope="col">Version</th><th scope="col">CVE connues</th><th scope="col">Où il tourne</th></tr></thead>
              <tbody>
                {r.items.map((c) => { const [name, group] = named(c.name); return (
                  <tr key={`${c.name}@${c.version}`}>
                    <td className="cell-main"><strong>{name}</strong>{group && <span className="muted small vuln-title">{group}</span>}</td>
                    <td className="num-cell">{c.version ?? "inconnue"}</td>
                    <td>{c.cves ? <Link to={`/vulnerabilites?${new URLSearchParams([["vue", "corriger"], ["q", name], ...qs])}`}>{plural(c.cves, "CVE ouverte", "CVE ouvertes")}</Link> : <span className="muted">aucune</span>}</td>
                    <td><ul className="plain parts-where">
                      {c.projects.slice(0, 5).map((p, i) => <li key={i}>{p.path ? <Link to={`/p/${p.instance}/${p.path}?vue=vulnerabilites`}>{p.path.split("/").at(-1)}</Link> : p.brick} {p.version}<Where instance={p.instance} path={p.path} extra={` · ${p.trees}`} /></li>)}
                      {c.places > 5 && <li><details className="more"><summary>et {plural(c.places - 5, "autre")}</summary><ul className="plain">
                        {c.projects.slice(5).map((p, i) => <li key={i}>{p.path ? <Link to={`/p/${p.instance}/${p.path}?vue=vulnerabilites`}>{p.path}</Link> : p.brick} {p.version}</li>)}
                        {c.places > c.projects.length && <li className="muted small">et {n(c.places - c.projects.length)} de plus : choisissez un workspace ou un groupe pour les voir.</li>}</ul></details></li>}
                    </ul></td>
                  </tr>); })}
              </tbody>
            </table>
          )}
          {r.count > r.items.length && <p className="muted small">Les {r.items.length} premières sur {n(r.count)} : ajoutez la version pour préciser.</p>}
        </div>
      )}
    </section>
  );
}
