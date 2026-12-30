// The sidebar: workspaces (GitLab instances), then groups and subgroups, as GitLab itself nests them. Scores roll up to parents.
// It filters, unfolds, reduces to a rail of portholes, and becomes a panel above the page on a small screen.
import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { QueryError } from "./status";
import { Link, useSearchParams } from "react-router-dom";
import { api, Group, Instance, meQuery, tenantLabel } from "../api";
import { brandIcon, type IconName } from "../lib/branding";

type Node = { path: string; name: string; projects: number; measured: number; sum: number; children: Map<string, Node> };

/** The dashboard of another scope, on the same tab and the same environment as the current page. */
export function useScopeUrl() {
  const [params] = useSearchParams();
  return (instance?: string, namespace?: string) => {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries({ instance, namespace, onglet: params.get("onglet"), env: params.get("env") })) if (v) q.set(k, v);
    return q.size ? `/?${q}` : "/";
  };
}

/** One tree per instance; a group without projects of its own still appears when a subgroup has some. */
export function buildTree(groups: Group[], instance: string): Node {
  const root: Node = { path: "", name: instance, projects: 0, measured: 0, sum: 0, children: new Map() };
  for (const g of groups.filter((x) => x.instance === instance)) {
    let node = root;
    const add = (n: Node) => { n.projects += g.projects; n.measured += g.measured; n.sum += g.score_sum; };
    add(root);
    g.path.split("/").forEach((seg, i, all) => {
      const path = all.slice(0, i + 1).join("/");
      if (!node.children.has(seg)) node.children.set(seg, { path, name: seg, projects: 0, measured: 0, sum: 0, children: new Map() });
      node = node.children.get(seg)!;
      add(node);
    });
  }
  return root;
}

const mean = (n: Pick<Node, "measured" | "sum">) => (n.measured ? Math.round(n.sum / n.measured) : null);
const band = (v: number | null) => (v == null ? "none" : v >= 75 ? "high" : v >= 50 ? "mid" : "low");
const plural = (n: number) => `${n} projet${n > 1 ? "s" : ""}`;
// Case and accents never hide a match: « secu » finds « Sécurité ».
const plain = (s: string) => s.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();

/** Two letters per instance, told apart: what every name starts with (« GitLab ») is left out, and Toulon and Toulouse differ. */
export function monograms(names: string[]): string[] {
  const words = names.map((n) => n.trim().split(/\s+/));
  let shared = 0;
  while (names.length > 1 && words.every((w) => w.length > shared + 1 && w[shared] === words[0][shared])) shared++;
  const taken = new Set<string>();
  return words.map((w) => {
    const letters = [...w.slice(shared).join("")].filter((c) => /[\p{L}\p{N}]/u.test(c));
    const first = (letters[0] ?? "?").toUpperCase();
    const options = letters.slice(1).map((c) => first + c.toLowerCase());
    const pick = options.find((o) => !taken.has(o)) ?? options[0] ?? first;
    taken.add(pick);
    return pick;
  });
}

/** The tree cut down to what matches; a group that matches keeps its subgroups, a parent stays to lead to its match. */
export function pruneTree(n: Node, q: string): Node | null {
  if (n.path && plain(n.name).includes(q)) return n;
  const kept = [...n.children].flatMap(([k, c]) => { const x = pruneTree(c, q); return x ? [[k, x] as const] : []; });
  return kept.length ? { ...n, children: new Map(kept) } : null;
}

function Name({ text, q }: { text: string; q: string }) {
  const at = q ? plain(text).indexOf(q) : -1;
  // Only where folding kept the length: otherwise the mark would fall beside the match.
  if (at < 0 || plain(text).length !== text.length) return <>{text}</>;
  return <>{text.slice(0, at)}<mark>{text.slice(at, at + q.length)}</mark>{text.slice(at + q.length)}</>;
}

function ScoreMark({ n }: { n: Node }) {
  const v = mean(n);
  return <span className={`side-score band-${band(v)}`} title={v == null ? "Aucun projet mesuré" : `Score moyen ${v}/100`}>{v ?? "—"}</span>;
}

/** A porthole: the scope's letters or icon, its average score as the ring around them. */
function Porthole({ n, children }: { n: Node; children: React.ReactNode }) {
  const v = mean(n);
  return (
    <span className={`porthole band-${band(v)}`} aria-hidden="true">
      <svg viewBox="0 0 36 36"><circle className="track" cx="18" cy="18" r="16" />{v != null && <circle className="value" cx="18" cy="18" r="16" pathLength="100" strokeDasharray={`${v} 100`} />}</svg>
      <span>{children}</span>
    </span>
  );
}

export function useScopeData() {
  const instances = useQuery({ queryKey: ["instances"], queryFn: () => api<Instance[]>("/instances"), staleTime: 300_000 });
  const groups = useQuery({ queryKey: ["groups"], queryFn: () => api<Group[]>("/groups"), staleTime: 60_000 });
  return { instances: instances.data ?? [], groups: groups.data ?? [], groupsRead: groups.isSuccess, loading: instances.isLoading || groups.isLoading, failed: [instances, groups].find((q) => q.isError && !q.data) };
}

/** Where a project lives, under its name: two projects of the same name on two instances or in two groups read apart. */
export function Where({ instance, path, extra }: { instance?: string | null; path?: string | null; extra?: string }) {
  const { instances } = useScopeData();
  if (!path) return null;
  return <span className="muted small vuln-title" title={path}>{instances.find((i) => i.slug === instance)?.name ?? instance} · {path.split("/").slice(0, -1).join("/") || "racine"}{extra}</span>;
}

// What is unfolded and whether the bar is reduced outlive the page: going from the dashboard to a project changes neither.
const unfolded = { current: new Set<string>() };
const RAIL = "periskope-sidebar";
const storedRail = () => { try { return localStorage.getItem(RAIL) === "rail"; } catch { return false; } };

export default function GroupNav({ instance, namespace }: { instance?: string; namespace?: string }) {
  const me = useQuery(meQuery);
  const { instances, groups, loading, failed } = useScopeData();
  const everything = tenantLabel(me.data);
  const scopeUrl = useScopeUrl();
  const [open, setOpen] = useState(unfolded.current);
  const [rail, setRail] = useState(storedRail);
  const [drawer, setDrawer] = useState(false);
  const [filter, setFilter] = useState("");
  const [tip, setTip] = useState<{ text: string; top: number } | null>(null);
  const nav = useRef<HTMLElement>(null), list = useRef<HTMLDivElement>(null);
  const id = useId();
  const q = plain(filter.trim());
  // The current group's ancestors open by themselves, so a shared link lands on a visible entry; before paint, so the tree does not jump.
  useLayoutEffect(() => {
    if (!instance) return;
    const segs = namespace?.split("/") ?? [];
    setOpen((o) => new Set([...o, instance, ...segs.map((_, i) => `${instance}:${segs.slice(0, i + 1).join("/")}`)]));
  }, [instance, namespace]);
  useEffect(() => { unfolded.current = open; }, [open]);
  // A new scope was chosen: on a small screen the panel has done its job.
  useEffect(() => { setDrawer(false); setTip(null); }, [instance, namespace]);
  // The current entry is in view in the bar's own scroll; the page itself never moves.
  useEffect(() => {
    const box = list.current, row = box?.querySelector<HTMLElement>(".side-row.current");
    if (!box || !row) return;
    const b = box.getBoundingClientRect(), r = row.getBoundingClientRect();
    if (r.top < b.top || r.bottom > b.bottom) box.scrollTop += r.top - b.top - b.height / 3;
  }, [instance, namespace, loading, rail]);

  const toggle = (k: string) => setOpen((o) => { const n = new Set(o); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  const reduce = (on: boolean) => {
    setRail(on); setTip(null); setFilter("");
    try { localStorage.setItem(RAIL, on ? "rail" : "full"); } catch { /* storage blocked: this page only */ }
  };

  const visible = instances.filter((i) => groups.some((g) => g.instance === i.slug));
  const letters = useMemo(() => monograms(visible.map((i) => i.name)), [visible.map((i) => i.name).join("\n")]);
  const trees = visible.map((i, at) => {
    const full = buildTree(groups, i.slug);
    // A workspace found by its name or its host keeps all its groups.
    const own = !q || plain(i.name).includes(q) || plain(new URL(i.url).host).includes(q);
    return { i, full, letters: letters[at], shown: own ? full : pruneTree(full, q), own };
  });
  const found = trees.filter((t) => t.shown);
  const all: Node = { path: "", name: everything, projects: 0, measured: 0, sum: 0, children: new Map() };
  for (const { full } of trees) { all.projects += full.projects; all.measured += full.measured; all.sum += full.sum; }

  // Arrows walk the entries as a file tree does: down and up, right to unfold, left to fold or go to the parent.
  const onKeyDown = (e: React.KeyboardEvent) => {
    const here = (e.target as HTMLElement).closest<HTMLElement>(".side-row");
    const links = [...(nav.current?.querySelectorAll<HTMLElement>(".side-row a") ?? [])];
    const from = here ? links.indexOf(here.querySelector("a")!) : -1;
    const fold = here?.querySelector<HTMLButtonElement>("button[aria-expanded]");
    if (e.key === "ArrowDown") links[Math.min(from + 1, links.length - 1)]?.focus();
    else if (e.key === "ArrowUp" && here) links[Math.max(from - 1, 0)]?.focus();
    else if (e.key === "ArrowRight" && here && !rail) { if (fold?.getAttribute("aria-expanded") === "false") fold.click(); else return; }
    else if (e.key === "ArrowLeft" && here && !rail) {
      if (fold?.getAttribute("aria-expanded") === "true") fold.click();
      else here.closest("ul")?.parentElement?.querySelector<HTMLElement>(".side-row a")?.focus();
    } else return;
    e.preventDefault();
  };
  const hint = (text: string) => ({
    onMouseEnter: (e: React.SyntheticEvent<HTMLElement>) => point(e, text), onFocus: (e: React.SyntheticEvent<HTMLElement>) => point(e, text),
    onMouseLeave: () => setTip(null), onBlur: () => setTip(null),
  });
  const point = (e: React.SyntheticEvent<HTMLElement>, text: string) => {
    if (!rail || !nav.current) return;
    const r = e.currentTarget.getBoundingClientRect();
    setTip({ text, top: r.top + r.height / 2 - nav.current.getBoundingClientRect().top });
  };
  const fold = (k: string, name: string, isOpen: boolean) => (
    <button type="button" className="side-fold" aria-expanded={isOpen} aria-label={`${isOpen ? "Replier" : "Déplier"} ${name}`} disabled={!!q} onClick={() => toggle(k)}>
      <Glyph name="nav.fold" />
    </button>
  );

  const branch = (inst: string, n: Node) => (
    <ul className="side-tree">
      {[...n.children.values()].sort((a, b) => a.name.localeCompare(b.name)).map((c) => {
        const k = `${inst}:${c.path}`;
        const current = instance === inst && namespace === c.path;
        const isOpen = !!q || open.has(k);
        return (
          <li key={c.path}>
            <div className={`side-row${current ? " current" : ""}`}>
              {/* The project count stays in the title: a bare number next to the score read as a second score. */}
              <Link to={scopeUrl(inst, c.path)} aria-current={current ? "page" : undefined} title={`${c.path} · ${plural(c.projects)}`}><span className="side-name"><Name text={c.name} q={q} /></span></Link>
              <ScoreMark n={c} />
              {c.children.size > 0 ? fold(k, c.name, isOpen) : <span aria-hidden="true" />}
            </div>
            {isOpen && c.children.size > 0 && branch(inst, c)}
          </li>
        );
      })}
    </ul>
  );

  const here = namespace?.split("/").at(-1) ?? instances.find((i) => i.slug === instance)?.name ?? instance ?? everything;
  return (
    <nav ref={nav} className={`side${rail ? " rail" : ""}${drawer ? " drawer-open" : ""}`} aria-label="Workspaces et groupes GitLab" onKeyDown={onKeyDown}>
      <button type="button" className="side-drawer" aria-expanded={drawer} aria-controls={`${id}-body`} onClick={() => setDrawer(!drawer)}>
        <span className="muted">Périmètre</span> <strong>{here}</strong> <Glyph name="nav.fold" />
      </button>
      <div className="side-body" id={`${id}-body`}>
        <div className="side-head">
          <label className="side-filter">
            <span className="sr-only">Filtrer les workspaces et les groupes</span>
            <Glyph name="nav.search" />
            <input type="search" placeholder="Filtrer les groupes" value={filter} autoComplete="off" spellCheck={false} onChange={(e) => setFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Escape" && filter) { e.preventDefault(); setFilter(""); }
                // Enter opens the first entry that matches, not the parents shown to lead to it.
                if (e.key === "Enter" && q) nav.current?.querySelector<HTMLElement>(".side-list .side-row:has(mark) a")?.click();
              }} />
          </label>
          <button type="button" className="side-reduce" aria-expanded={!rail} aria-label={rail ? "Agrandir la barre latérale" : "Réduire la barre latérale"} title={rail ? "Agrandir" : "Réduire"} onClick={() => reduce(!rail)}>
            <Glyph name={rail ? "nav.expand" : "nav.reduce"} />
          </button>
        </div>
        <div className="side-list" ref={list} onScroll={() => tip && setTip(null)}>
          {!q && (
            <div className={`side-row side-inst${!instance ? " current" : ""}`} {...hint(`${everything}, ${plural(all.projects)}, score moyen ${mean(all) ?? "inconnu"}`)}>
              <Link to={scopeUrl()} aria-current={!instance ? "page" : undefined}>
                <Porthole n={all}><Glyph name="nav.tenant" /></Porthole>
                <span className="side-label"><span className="side-name">{everything}</span><span className="side-sub">{loading ? "Chargement…" : `${visible.length} workspace${visible.length > 1 ? "s" : ""}`}</span></span>
              </Link>
              <ScoreMark n={all} />
              <span aria-hidden="true" />
            </div>
          )}
          {loading && <div className="side-loading" aria-hidden="true">{[0, 1, 2, 3].map((x) => <span key={x} className="skeleton-line" />)}</div>}
          {failed && <QueryError q={failed} />}
          {found.map(({ i, full, shown, letters: two, own }) => {
            const current = instance === i.slug && !namespace;
            const isOpen = q ? !own : open.has(i.slug);
            return (
              <div key={i.slug} className={`side-block${instance === i.slug ? " inside" : ""}`}>
                <div className={`side-row side-inst${current ? " current" : ""}`} {...hint(`${i.name}, ${plural(full.projects)}, score moyen ${mean(full) ?? "inconnu"}`)}>
                  <Link to={scopeUrl(i.slug)} aria-current={current ? "page" : undefined} title={rail ? undefined : `${new URL(i.url).host} · ${plural(full.projects)}`}>
                    <Porthole n={full}>{two}</Porthole>
                    <span className="side-label"><span className="side-name"><Name text={i.name} q={q} /></span><span className="side-sub">{new URL(i.url).host}</span></span>
                  </Link>
                  <ScoreMark n={full} />
                  {fold(i.slug, i.name, isOpen)}
                </div>
                {isOpen && branch(i.slug, shown!)}
              </div>
            );
          })}
          {q && !found.length && !loading && <p className="side-none" role="status">Aucun workspace ni aucun groupe ne contient « {filter.trim()} ».</p>}
        </div>
      </div>
      {tip && <span className="side-tip" style={{ top: tip.top }} aria-hidden="true">{tip.text}</span>}
    </nav>
  );
}

/** An icon of the bar, redrawn by a fork like the others (lib/icons.ts). */
function Glyph({ name }: { name: IconName }) {
  return <svg className="side-glyph" viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">{brandIcon(name).map((d) => <path key={d} d={d} />)}</svg>;
}

/** Tableau de bord › instance › group › subgroup, each a link to that scope; the last item is the current page. `url`, `root`: those of
 *  another page than the dashboard. */
export function ScopeCrumbs({ instance, namespace, instances, tail, url, root = "Tableau de bord" }: { instance?: string; namespace?: string; instances: Instance[]; tail?: React.ReactNode;
  url?: (instance?: string, namespace?: string) => string; root?: string }) {
  const segs = namespace?.split("/") ?? [];
  const inst = instances.find((i) => i.slug === instance);
  const dashboard = useScopeUrl(), scopeUrl = url ?? dashboard;
  return (
    <nav className="crumbs" aria-label="Fil d'Ariane">
      <Link to={scopeUrl()}>{root}</Link>
      {instance && <> <span aria-hidden="true">›</span> <Link to={scopeUrl(instance)}>{inst?.name ?? instance}</Link></>}
      {segs.map((s, i) => <span key={i}> <span aria-hidden="true">›</span> <Link to={scopeUrl(instance, segs.slice(0, i + 1).join("/"))}>{s}</Link></span>)}
      {tail && <> <span aria-hidden="true">›</span> {tail}</>}
    </nav>
  );
}
