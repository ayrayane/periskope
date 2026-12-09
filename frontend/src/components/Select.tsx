// Filter dropdown: a pill that opens a short list, driven like a native select (ARIA select-only combobox: focus stays
// on the pill, arrows move, Enter or Space picks, Escape closes, a letter jumps to the next option starting with it).
import { KeyboardEvent, useEffect, useId, useRef, useState } from "react";

export default function Select<T extends string>({ label, hideLabel, value, options, onChange, disabled }: {
  label: string; hideLabel?: boolean; value: T; options: readonly (readonly [T, string])[]; onChange: (value: T) => void; disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [end, setEnd] = useState(false);
  const id = useId();
  const root = useRef<HTMLDivElement>(null);
  const pill = useRef<HTMLButtonElement>(null);
  const current = Math.max(0, options.findIndex(([v]) => v === value));
  const last = options.length - 1;

  useEffect(() => {
    if (!open) return;
    const away = (e: PointerEvent) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    document.addEventListener("pointerdown", away);
    return () => document.removeEventListener("pointerdown", away);
  }, [open]);
  useEffect(() => { if (open) document.getElementById(`${id}-${active}`)?.scrollIntoView?.({ block: "nearest" }); }, [open, active, id]);

  const show = () => {
    // A pill in the right half opens its list leftwards, so the list never runs off the screen.
    const box = pill.current?.getBoundingClientRect();
    setEnd(!!box && box.left > window.innerWidth / 2);
    setActive(current);
    setOpen(true);
  };
  const pick = (i: number) => {
    setOpen(false);
    pill.current?.focus();
    if (options[i][0] !== value) onChange(options[i][0]);
  };
  const keys = (e: KeyboardEvent) => {
    if (!open) {
      if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) { e.preventDefault(); show(); }
      return;
    }
    const move: Record<string, number> = { ArrowDown: Math.min(active + 1, last), ArrowUp: Math.max(active - 1, 0), Home: 0, End: last };
    if (e.key in move) { e.preventDefault(); setActive(move[e.key]); }
    else if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(active); }
    else if (e.key === "Escape") { e.preventDefault(); setOpen(false); }
    else if (e.key === "Tab") setOpen(false);
    else if (e.key.length === 1) {
      const order = [...options.keys()].map((i) => (active + 1 + i) % options.length);
      const hit = order.find((i) => options[i][1].toLowerCase().startsWith(e.key.toLowerCase()));
      if (hit !== undefined) setActive(hit);
    }
  };

  return (
    <div className="select" ref={root}>
      <button ref={pill} type="button" className="chip" role="combobox" aria-haspopup="listbox" aria-expanded={open} disabled={disabled}
        aria-controls={`${id}-list`} aria-labelledby={`${id}-label ${id}-value`} aria-activedescendant={open ? `${id}-${active}` : undefined}
        onClick={() => (open ? setOpen(false) : show())} onKeyDown={keys}>
        <span id={`${id}-label`} className={hideLabel ? "sr-only" : "select-label"}>{label}</span>
        <span id={`${id}-value`} className="select-value">{options[current]?.[1]}</span>
        <svg className="select-chevron" viewBox="0 0 12 12" aria-hidden="true"><path d="M2.5 4.5 6 8l3.5-3.5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
      </button>
      {open && (
        // Clicks on the list keep the focus on the pill, where the keyboard keeps working.
        <ul id={`${id}-list`} role="listbox" aria-labelledby={`${id}-label`} className={end ? "end" : undefined} onMouseDown={(e) => e.preventDefault()}>
          {options.map(([v, text], i) => (
            <li key={v} id={`${id}-${i}`} role="option" aria-selected={i === current} className={i === active ? "active" : undefined}
              onPointerEnter={() => setActive(i)} onClick={() => pick(i)}>
              <svg className="select-check" viewBox="0 0 14 14" aria-hidden="true"><path d="m3 7.5 2.5 2.5L11 4.5" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" /></svg>
              {text}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
