// Table helpers: sortable column headers that announce their state (aria-sort), and a status filter that shows its counts.
import { useEffect, useId, useRef, useState } from "react";

/** A search field and its ?q=: what is typed goes to the address after a pause, what Back or a link puts in the address comes back to the field. */
export function useUrlSearch(q: string, push: (value: string | null) => void) {
  const [text, setText] = useState(q);
  const sent = useRef(q), latest = useRef(push);
  latest.current = push;
  useEffect(() => { if (q !== sent.current) { sent.current = q; setText(q); } }, [q]);
  useEffect(() => {
    const t = setTimeout(() => { const v = text.trim(); if (v !== sent.current) { sent.current = v; latest.current(v || null); } }, 250);
    return () => clearTimeout(t);
  }, [text]);
  return [text, setText] as const;
}

export type SortState<K extends string> = { key: K; dir: "asc" | "desc" };

export function useSort<K extends string>(initial: SortState<K>) {
  const [sort, setSort] = useState(initial);
  const toggle = (key: K) => setSort((s) => (s.key === key ? { key, dir: s.dir === "asc" ? "desc" : "asc" } : { key, dir: "asc" }));
  return { sort, toggle };
}

/** Compares two rows on the sorted column, ties broken by the given fallback so the order is always stable. */
export function compareBy<T, K extends string>(sort: SortState<K>, value: (row: T, key: K) => string | number, tie: (a: T, b: T) => number) {
  return (a: T, b: T) => {
    const x = value(a, sort.key), y = value(b, sort.key);
    const c = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), "fr");
    return (sort.dir === "asc" ? c : -c) || tie(a, b);
  };
}

export function SortTh<K extends string>({ k, label, sort, onSort, className }: { k: K; label: string; sort: SortState<K>; onSort: (k: K) => void; className?: string }) {
  const active = sort.key === k;
  return (
    <th scope="col" className={className} aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}>
      <button type="button" className="th-sort" onClick={() => onSort(k)}>
        {label}<span className="th-arrow" aria-hidden="true">{active ? (sort.dir === "asc" ? "↑" : "↓") : "↕"}</span>
      </button>
    </th>
  );
}

export function StatusFilter<V extends string>({ label, options, value, onChange }: {
  label: string; options: { value: V; label: string; count: number; tone?: string }[]; value: V; onChange: (v: V) => void;
}) {
  return (
    <div className="status-filter" role="group" aria-label={label}>
      {options.map((o) => (
        <button key={o.value} type="button" aria-pressed={value === o.value} className={o.tone ? `sf-${o.tone}` : undefined} onClick={() => onChange(o.value)}>
          {o.label} <span className="sf-count">{o.count}</span>
        </button>
      ))}
    </div>
  );
}

/** One choice among a few: native radios dressed as the segmented buttons, so the arrow keys move the choice as a screen reader expects. */
export function Segmented<V extends string | number | boolean>({ label, options, value, onChange, disabled }: {
  label: string; options: readonly (readonly [V, string, string?])[]; value: V | null; onChange: (v: V) => void; disabled?: (v: V) => boolean;
}) {
  const name = useId();
  return (
    <div className="status-filter segmented" role="radiogroup" aria-label={label}>
      {options.map(([k, text, hint]) => (
        <label key={String(k)} title={hint}>
          <input type="radio" name={name} checked={value === k} disabled={disabled?.(k)} onChange={() => onChange(k)} />
          <span>{text}</span>
        </label>
      ))}
    </div>
  );
}
