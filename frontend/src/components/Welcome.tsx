// A first visit: three concrete first steps drawn from the scope's own figures. Help the page offers, not a tour pushed on the reader.
import { useState } from "react";
import { Link } from "react-router-dom";
import { Summary } from "../api";
import { practice } from "../labels";

const KEY = "periskope-welcome-hidden";

/** Shown until the reader hides it; reopened from the dashboard's title. */
export function useWelcome() {
  const [open, setOpen] = useState(() => { try { return localStorage.getItem(KEY) !== "1"; } catch { return true; } });
  const show = (v: boolean) => {
    setOpen(v);
    try { if (v) localStorage.removeItem(KEY); else localStorage.setItem(KEY, "1"); } catch { /* storage off: shown again next visit */ }
  };
  return [open, show] as const;
}

export default function Welcome({ s, analyse, onClose }: { s?: Summary; analyse: string; onClose: () => void }) {
  const find = () => document.querySelector<HTMLInputElement>(".quickfind input")?.focus();
  const gap = s?.gaps[0];
  const late = s?.lowest.slice(0, 3) ?? [];
  const now = s?.vulns?.by_response.immediate ?? 0;
  return (
    <section className="card welcome" aria-labelledby="welcome-title">
      <div className="welcome-head">
        <h2 id="welcome-title">Par où commencer</h2>
        <button type="button" className="btn-soft" onClick={onClose}>Masquer ce guide</button>
      </div>
      <p className="card-sub">Periskope vérifie chaque projet GitLab sur les pratiques DevSecOps : ce qui est en place, ce qui manque, et comment l'ajouter. Trois façons de démarrer :</p>
      <ol className="welcome-steps">
        <li>
          <h3>Ouvrez votre projet</h3>
          <p>Cherchez-le par son nom (touche <kbd>/</kbd> partout). Sa fiche montre les pratiques en place, celles qui manquent, et pour chacune «&nbsp;Comment corriger&nbsp;».</p>
          {late.length > 0 && <p className="muted small">Les plus en retard : {late.map((p, i) => (
            <span key={`${p.instance}/${p.path}`}>{i > 0 && ", "}<Link to={`/p/${p.instance}/${p.path}`} title={p.path}>{p.path.split("/").at(-1)}</Link></span>
          ))}</p>}
          <button type="button" className="btn-ink" onClick={find}>Chercher un projet</button>
        </li>
        <li>
          <h3>Ajoutez ce qui manque le plus</h3>
          <p>{gap
            ? <><strong>{practice(gap.activity)}</strong> manque dans {gap.missing} projet{gap.missing > 1 ? "s" : ""} sur {gap.measured}. L'analyse classe les pratiques absentes, de la plus fréquente à la plus rare.</>
            : "L'analyse classe les pratiques absentes, de la plus fréquente à la plus rare."}</p>
          <Link className="btn-soft" to={analyse}>Voir l'analyse</Link>
        </li>
        <li>
          <h3>Traitez les vulnérabilités urgentes</h3>
          <p>{!s?.vulns ? "Les failles connues des dépendances et des images, classées par urgence."
            : now ? <><strong>{now}</strong> vulnérabilité{now > 1 ? "s" : ""} à corriger tout de suite, d'après leur exploitation et leur exposition.</>
            : "Aucune vulnérabilité à corriger tout de suite : les autres ont un délai."}</p>
          <Link className="btn-soft" to="/vulnerabilites">Voir les vulnérabilités</Link>
        </li>
      </ol>
      <p className="muted small welcome-foot">Un mot inconnu ? Le <Link to="/glossaire">glossaire</Link> explique le score, le socle niveau 1, le niveau cible et les workspaces.</p>
    </section>
  );
}
