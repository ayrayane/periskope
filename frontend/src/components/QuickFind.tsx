import { useQuery } from "@tanstack/react-query";
import { useEffect, useId, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { api, type ProjectRow } from "../api";
import { useScopeData } from "./GroupNav";

type Seen = Pick<ProjectRow, "instance" | "path"> & { score?: number | null };
/** A line of the list that is no project: a CVE's sheet, a component's use. */
interface Way { to: string; name: string; hint: string }
const isWay = (x: Seen | Way): x is Way => "to" in x;
const RECENT = "periskope-recent";
// Browser storage may be off (private window) or hold anything: only well-formed entries are kept, nothing breaks.
const recall = (): Seen[] => {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(RECENT) ?? "[]");
    return Array.isArray(v) ? v.filter((r) => typeof r?.instance === "string" && typeof r?.path === "string") : [];
  } catch { return []; }
};
// A lone « % » in the address is not an error worth breaking the header for.
const decode = (s: string) => { try { return decodeURIComponent(s); } catch { return s; } };

/** Go anywhere from any page: type part of a project's path, a CVE, or the name of a component to see where it is used, then pick with the
 * arrows. « / » focuses the field (WAI-ARIA combobox). Empty, it offers the last five projects opened in this browser. */
export default function QuickFind() {
  const [text, setText] = useState("");
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const { instances } = useScopeData();
  const navigate = useNavigate();
  // Set by Escape: the list is dismissed, so Enter has nothing on screen to open.
  const dismissed = useRef(false);
  const m = useLocation().pathname.match(/^\/p\/([^/]+)\/(.+)$/);
  const [instance, path] = m ? [decode(m[1]), decode(m[2])] : [];
  const other = (r: Seen) => r.instance !== instance || r.path !== path;
  useEffect(() => {
    if (instance === undefined || path === undefined) return;
    const list = [{ instance, path }, ...recall().filter((r) => r.instance !== instance || r.path !== path)].slice(0, 5);
    try { localStorage.setItem(RECENT, JSON.stringify(list)); } catch { /* storage off: no recent list */ }
  }, [instance, path]);
  const list = useId();
  // One request per pause in typing, not per key.
  useEffect(() => { const t = setTimeout(() => setQ(text.trim()), 200); return () => clearTimeout(t); }, [text]);
  const found = useQuery({
    queryKey: ["quickfind", q],
    queryFn: () => api<{ items: ProjectRow[] }>(`/projects?${new URLSearchParams({ q, limit: "8" })}`),
    enabled: q.length >= 2, staleTime: 60_000,
  });
  const searching = q.length >= 2 && text.trim() !== "";
  // After the projects: the CVE typed, else the component of that name. The question of the day a flaw is announced, from any page.
  const cve = /^(cve-\d{4}-\d{4,}|ghsa(-[a-z0-9]{4}){3})$/i.exec(q)?.[0];
  const ways: Way[] = !searching || !found.isSuccess ? [] : cve
    ? [{ to: `/vulnerabilites/cve/${/^cve/i.test(cve) ? cve.toUpperCase() : `GHSA${cve.slice(4).toLowerCase()}`}`, name: /^cve/i.test(cve) ? cve.toUpperCase() : cve, hint: "Ouvrir la fiche de cette CVE" }]
    : [{ to: `/vulnerabilites?${new URLSearchParams({ vue: "composants", q })}`, name: `Où est utilisé « ${q} » ?`, hint: "Chercher ce composant dans les versions en service" }];
  const items: (Seen | Way)[] = !text.trim() ? (open ? recall().filter(other) : []) : searching ? [...(found.data?.items ?? []), ...ways] : [];
  useEffect(() => setActive(0), [q]);
  // The list can shrink under the highlight (a refetch, the project just opened left out): back to the first then.
  const at = active < items.length ? active : 0;
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || t.closest("input, textarea, select, [contenteditable=true]")) return;
      e.preventDefault();
      input.current?.focus();
    };
    addEventListener("keydown", onKey);
    return () => removeEventListener("keydown", onKey);
  }, []);
  const go = (p: Seen | Way) => {
    setText(""); setQ(""); setOpen(false); setActive(0);
    input.current?.blur();
    navigate(isWay(p) ? p.to : `/p/${p.instance}/${p.path}`);
  };
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      setOpen(true);
      dismissed.current = false;
      if (items.length) setActive((at + (e.key === "ArrowDown" ? 1 : items.length - 1)) % items.length);
    } else if (e.key === "Enter" && items[at] && !dismissed.current) {
      // Not tied to `open`: a page that takes the focus as it loads closes the list a moment before the key.
      e.preventDefault();
      go(items[at]);
    } else if (e.key === "Escape") {
      dismissed.current = true;
      // First Escape closes the list, the second clears and leaves the field, so a later « / » is a shortcut again.
      if (open) { e.preventDefault(); setOpen(false); } else { setText(""); input.current?.blur(); }
    }
  };
  const shown = open && (searching || items.length > 0), projects = items.filter((x) => !isWay(x)).length;
  return (
    <div className="quickfind" onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false); }}>
      <label className="sr-only" htmlFor={`${list}-input`}>Aller à un projet, une CVE ou un composant</label>
      <input id={`${list}-input`} ref={input} type="search" placeholder="Rechercher…" title="Un projet, une CVE ou un composant" autoComplete="off" spellCheck={false}
        role="combobox" aria-expanded={shown} aria-controls={list} aria-autocomplete="list"
        aria-activedescendant={shown && items[at] ? `${list}-${at}` : undefined}
        value={text} onChange={(e) => { setText(e.target.value); setOpen(true); dismissed.current = false; }}
        onFocus={() => { setOpen(true); dismissed.current = false; }} onKeyDown={onKeyDown} />
      <kbd className="quickfind-key" aria-hidden="true">/</kbd>
      {/* How many projects the search found, said once the answer is in. */}
      <span className="sr-only" role="status">{searching && found.isSuccess && !found.isFetching ? `${projects} projet${projects > 1 ? "s" : ""} trouvé${projects > 1 ? "s" : ""}` : ""}</span>
      <ul id={list} role="listbox" aria-label={searching ? "Résultats" : "Projets ouverts récemment"} data-caption={searching ? undefined : "Ouverts récemment"} className="quickfind-list" hidden={!shown}>
        {searching && !found.isFetching && found.isSuccess && !projects && <li role="option" aria-selected={false} aria-disabled="true" className="quickfind-none">Aucun projet ne contient « {q} » dans son nom ou son chemin</li>}
        {items.map((p, i) => (
          <li key={isWay(p) ? p.to : `${p.instance}/${p.path}`} id={`${list}-${i}`} role="option" aria-selected={i === at}
            onMouseDown={(e) => e.preventDefault()} onClick={() => go(p)} onMouseEnter={() => setActive(i)}>
            <span className="quickfind-name">{isWay(p) ? p.name : p.path.split("/").at(-1)}</span>
            <span className="quickfind-path">{isWay(p) ? p.hint : `${instances.find((i) => i.slug === p.instance)?.name ?? p.instance} · ${p.path.split("/").slice(0, -1).join("/")}`}</span>
            {!isWay(p) && p.score !== undefined && <span className="quickfind-score">{p.score == null ? "non mesuré" : `${Math.round(p.score)}/100`}</span>}
          </li>
        ))}
        {searching && found.isError && <li role="option" aria-selected={false} aria-disabled="true" className="quickfind-none">Recherche indisponible pour le moment</li>}
      </ul>
    </div>
  );
}
