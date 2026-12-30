// How to fix a check: numbered steps, a snippet to copy into the named file, and the official docs. Closed by default.
// `about` names the check for screen readers, where a page repeats this button on every row.
import { useState } from "react";
import { copyText, safeHref, type Fix } from "../api";

/** A block to copy: where it goes (a file, a terminal), its text, and the button that says whether it was copied. `about` names it for
 *  screen readers where several blocks go to the same place. */
export function Snippet({ file, code, about = file }: { file: string; code: string; about?: string }) {
  const [said, setSaid] = useState("");
  const copy = () => copyText(code).then(() => "Copié", () => "Copie refusée par le navigateur").then((m) => { setSaid(m); setTimeout(() => setSaid(""), 2000); });
  return (
    <div className="snippet">
      <div className="snippet-head">
        <span className="mono">{file}</span>
        <span className="snippet-copy"><span role="status">{said}</span><button type="button" className="secondary" onClick={copy} aria-label={`Copier : ${about}`}>Copier</button></span>
      </div>
      <pre><code>{code}</code></pre>
    </div>
  );
}

export default function FixGuide({ fix, about, open = false }: { fix: Fix | null | undefined; about?: string; open?: boolean }) {
  if (!fix) return null;
  return (
    <details className="fix" open={open}>
      <summary>Comment corriger{about && <span className="sr-only"> : {about}</span>}</summary>
      {fix.tier && <p className="fix-tier">Nécessite GitLab {fix.tier}</p>}
      <ol className="fix-steps">{fix.steps.map((s) => <li key={s}>{s}</li>)}</ol>
      {fix.snippet && <Snippet file={fix.snippet.file} code={fix.snippet.code} />}
      <ul className="fix-docs">
        {fix.docs.map((d) => <li key={d.url}><a href={safeHref(d.url)} target="_blank" rel="noreferrer">{d.title}<span className="sr-only"> (nouvel onglet)</span> ↗</a></li>)}
      </ul>
    </details>
  );
}
