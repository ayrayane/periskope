// Plain-language definitions next to the words people stumble on. One glossary, so a term always means the same thing.
import { useEffect, useId, useRef, useState } from "react";

export const GLOSSARY = {
  // Organisation and scope
  tenant: "L'ensemble de vos workspaces, sous un seul nom. C'est la vue la plus large du tableau de bord.",
  workspace: "Un GitLab et les outils qui l'accompagnent : SonarQube, Dependency-Track, Harbor et Nexus. Chaque workspace est analysé avec ses propres outils.",
  groupe: "Un groupe GitLab et tous ses sous-groupes. Choisir un groupe à gauche du tableau de bord ramène tous les chiffres à ses projets.",
  perimetre: "Les projets que vous voyez : ceux dont vous êtes membre dans GitLab, ou tout un workspace si vous le gérez. Periskope reprend les droits de GitLab, il n'en donne aucun de plus.",
  environnement: "Production, Test ou Développement, d'après le topic GitLab du projet (prod, test ou dev). Un projet sans aucun de ces topics est « non classé ».",
  cadrage: "Ce qu'un administrateur retire de l'analyse, avec une raison : un contrôle ou une pratique, pour un projet, un groupe ou un workspace. Une pratique retirée est « écartée » et ne compte plus dans le score.",
  journal: "Qui a fait quoi dans Periskope : décisions sur les CVE, profils, cadrage, lancements d'analyse, réglages. En lecture seule.",
  // DevSecOps maturity
  dsomm: "OWASP DevSecOps Maturity Model : un référentiel public de pratiques DevSecOps rangées par dimension et par niveau, de 1 (base) à 5 (avancé).",
  dimension: "Les cinq familles du référentiel DSOMM : Construction et déploiement, Culture et organisation, Mise en œuvre, Collecte d'informations, Tests et vérification.",
  activite: "Une pratique DevSecOps du référentiel OWASP DSOMM, par exemple « branche protégée » ou « scan de secrets ». Chacune a un niveau de 1 (base) à 5 (avancé).",
  cible: "Niveau DSOMM (1 à 5) que le projet doit atteindre. Seules les pratiques jusqu'à ce niveau comptent dans le score.",
  socle: "Les pratiques de niveau 1 du référentiel DSOMM : le minimum (code versionné, pipeline, branche protégée, revue de code, détection de secrets…). Un projet a son socle quand toutes sont en place.",
  preuve: "Un contrôle automatique que Periskope fait dans GitLab, le dépôt ou SonarQube. Les preuves décident si une pratique est en place.",
  statuts: "En place : toutes les preuves sont réunies. Partielle : une partie seulement. Absente : aucune. Indéterminée : impossible à vérifier (source muette). Sans objet : ne concerne pas ce projet. Écartée : retirée du périmètre par un administrateur.",
  score: "Part des pratiques DevSecOps (référentiel DSOMM) en place jusqu'au niveau cible du projet. 100 = niveau cible atteint. Une pratique partielle compte pour moitié ; ce qui n'a pas pu être mesuré ne fait pas baisser le score.",
  couverture: "Part des pratiques que Periskope a réussi à mesurer. Une couverture basse veut dire que le score repose sur peu d'éléments : il manque une source (SonarQube, rapports CI…).",
  tendance: "En progrès ou en recul : le score d'aujourd'hui comparé à celui d'il y a 30 jours. Un projet qui n'a pas encore 30 jours d'historique, ou dont la liste des preuves a changé depuis, n'est pas comparé.",
  corriger: "Sous chaque pratique absente, les étapes concrètes pour la mettre en place dans GitLab. Certaines se corrigent directement : « Corriger dans GitLab » montre d'abord le changement, puis l'applique avec votre propre compte.",
  // GitLab and CI/CD
  pipeline: "La suite de jobs que GitLab CI lance à chaque push : construction, tests, scans de sécurité, déploiement. Sans pipeline, aucun contrôle automatique ne tourne.",
  mr: "Merge request : la demande de fusionner une branche dans une autre. C'est là que se font la revue de code, les approbations et les contrôles du pipeline avant fusion.",
  branche_protegee: "Une branche (souvent main) sur laquelle on ne peut pas pousser directement ni réécrire l'historique : tout passe par une merge request.",
  approbation: "L'accord d'une autre personne sur une merge request avant sa fusion. C'est la preuve qu'une revue de code a eu lieu.",
  commit_signe: "Un commit accompagné d'une signature (GPG, SSH ou certificat X.509) qui prouve qui l'a écrit. GitLab l'affiche « Verified ».",
  rapports_ci: "Les résultats que publient les jobs de sécurité du pipeline (SAST, secrets, dépendances, conteneurs, DAST). Periskope les lit pour savoir si un scan tourne vraiment, pas seulement s'il est déclaré.",
  sast: "Static Application Security Testing : l'analyse du code source à la recherche de failles (injection, mauvaise cryptographie…), sans l'exécuter.",
  dast: "Dynamic Application Security Testing : l'attaque automatique de l'application en marche, de l'extérieur, comme le ferait un attaquant.",
  secrets: "La recherche de mots de passe, jetons ou clés laissés dans le code ou l'historique Git. Un secret poussé une fois reste dans l'historique : il faut le révoquer.",
  runner: "Le programme qui exécute les jobs du pipeline. Un runner Kubernetes crée un pod neuf (un conteneur à usage unique) pour chaque job et le détruit après : rien ne passe d'un projet à l'autre.",
  automerge: "La fusion automatique d'une merge request quand son pipeline est vert, sans attendre une relecture. Réservée aux petites mises à jour de dépendances.",
  webhook: "Le message que GitLab envoie à Periskope après un push ou une fusion : le projet est réanalysé une dizaine de minutes après, sans attendre la nuit.",
  editions: "GitLab existe en édition gratuite, Premium et Ultimate. Certaines protections n'existent que dans les éditions payantes : Periskope le dit à côté du guide.",
  // Tools
  renovate: "Un robot qui ouvre à votre place les merge requests de mise à jour des dépendances, dont celles qui corrigent une CVE.",
  hotspot: "Un endroit du code que SonarQube demande de relire parce qu'il touche à la sécurité. Ce n'est pas forcément une faille : une personne tranche entre sans risque, corrigé et risque accepté.",
  sonarqube: "L'outil d'analyse de qualité et de sécurité du code. Sa « quality gate » dit si le code passe le seuil fixé (bugs, failles, couverture de tests).",
  dependency_track: "L'outil qui reçoit les SBOM des projets et y trouve les CVE connues, version par version. Periskope en tire les vulnérabilités des dépendances.",
  harbor: "Le registre d'images de conteneurs du workspace. Il scanne les images et peut en refuser une trop vulnérable.",
  nexus: "Le dépôt de paquets du workspace (npm, Maven, PyPI…), qui sert de miroir contrôlé aux registres publics.",
  source_autorisee: "Les registres d'où un projet a le droit de tirer images et paquets : le Harbor et le Nexus de son workspace, plus ceux que l'organisation autorise. Une image venue d'ailleurs est signalée.",
  digest: "L'empreinte exacte d'une image de conteneur (sha256:…). Un tag comme « latest » peut désigner une autre image demain ; un digest, jamais.",
  // Vulnerabilities
  xss: "Cross-site scripting : une faille qui laisse un attaquant glisser dans une page un script exécuté par le navigateur des autres.",
  brique: "Un morceau de votre produit livré séparément : un projet GitLab, construit dans une version donnée. Chaque version de brique a son SBOM et ses CVE.",
  transitive: "Une dépendance que vous n'avez pas déclarée : une autre l'apporte. On la corrige en mettant à jour celle qui l'apporte ou, à défaut, en imposant la bonne version.",
  purl: "Package URL : le nom exact d'un paquet et de sa version, par exemple pkg:npm/lodash@4.17.21. Sans purl, Dependency-Track ne rapproche un composant d'aucune CVE : son zéro ne prouve rien.",
  cve: "Common Vulnerabilities and Exposures : l'identifiant public d'une faille connue, par exemple CVE-2021-44228 (Log4Shell).",
  cvss: "Common Vulnerability Scoring System : la note de gravité d'une faille, de 0 à 10 (critique à partir de 9). Periskope l'ajuste au contexte du projet grâce à son profil d'exposition.",
  ssvc: "Une méthode (CISA) qui décide de l'urgence d'une faille d'après son exploitation, l'exposition du projet et son impact, plutôt que sa seule gravité. Quatre réponses, chacune avec son délai : Immédiat (tout de suite), Hors cycle (sans attendre la prochaine version), Planifié (dans une version prévue), Différé (à la prochaine maintenance).",
  delai: "Chaque réponse SSVC a un délai de correction. Il part de la première détection dans le projet : livrer une nouvelle version qui porte encore la CVE ne le remet pas à zéro. Si la CVE, déjà détectée, entre ensuite dans KEV, il repart de cette entrée. Passé ce délai, la vulnérabilité est « hors délai ».",
  a_temps: "Parmi les CVE qui devaient être corrigées ces 90 derniers jours, celles qui l'ont été avant leur échéance. Une CVE encore ouverte hors délai compte comme manquée : le taux ne monte pas en oubliant les retards.",
  responsable: "La personne à qui l'issue GitLab d'une CVE est attribuée. Sans issue, ou avec une issue que personne n'a prise, la CVE est « sans responsable ». Une issue fermée alors que la version qui tourne porte toujours la CVE l'est aussi.",
  registre: "La mémoire des CVE : quand chacune est apparue dans un projet, son échéance, quand elle est partie et pourquoi. Il s'exporte en CSV, comme preuve pour un audit.",
  kev: "Known Exploited Vulnerabilities : le catalogue de la CISA des failles exploitées dans la nature. Une CVE au KEV est attaquée aujourd'hui.",
  epss: "Exploit Prediction Scoring System : la probabilité qu'une CVE soit exploitée dans les 30 jours, publiée chaque jour par FIRST. Au-dessus de 10 %, l'exploitation est jugée probable.",
  certfr: "Les avis et alertes du CERT-FR (ANSSI). Une CVE visée par une alerte CERT-FR est signalée dans les listes.",
  sbom: "Software Bill of Materials : la liste des composants et versions d'un logiciel (format CycloneDX). Sans SBOM, aucun outil ne peut dire quelles CVE touchent le projet : son zéro ne prouve rien.",
  version_livree: "Une version d'un produit suivie dans Dependency-Track, avec ses composants tels qu'ils sont déployés. Elle dit quelles CVE touchent ce qui tourne vraiment.",
  profil: "Un type d'environnement décrit une fois par la cellule cyber (exposition, SSO, données, criticité) et attribué à des groupes ou des projets. Il ajuste la gravité de chaque CVE à son contexte.",
  arbitrer: "Ce que la règle automatique ne tranche pas seule, et que la cellule cyber décide : nouvelle exploitation, proposition d'une équipe, décision qui arrive à échéance, sources en désaccord sur le CVSS.",
  vex: "Vulnerability Exploitability eXchange : un fichier qui déclare qu'une CVE ne touche pas le produit (code jamais appelé, protégé…) ou qu'un risque est accepté jusqu'à une date. C'est ainsi qu'on déclare un faux positif.",
  couverture_vulns: "Part des projets dont on connaît vraiment les vulnérabilités : ceux qui en remontent, et ceux qui publient un SBOM sans CVE trouvée. Les autres ont un zéro qui ne prouve rien.",
  chiffres: "Le score (sur 100) dit quelle part des pratiques attendues jusqu'au niveau cible est en place : 100 = niveau cible atteint. La couverture dit quelle part Periskope a pu vérifier : basse, le score repose sur peu d'éléments.",
} as const;
type Term = keyof typeof GLOSSARY;

// The glossary page, by theme: the name shown, then the terms in reading order. « chiffres » is only a pop-up, score and coverage together.
const SECTIONS: { title: string; terms: [Term, string][] }[] = [
  { title: "Organisation et périmètre", terms: [["tenant", "Tenant"], ["workspace", "Workspace"], ["groupe", "Groupe"], ["perimetre", "Périmètre"], ["environnement", "Environnement"], ["cadrage", "Cadrage"], ["journal", "Journal"]] },
  { title: "Maturité DevSecOps", terms: [["dsomm", "DSOMM"], ["dimension", "Dimension"], ["activite", "Pratique"], ["cible", "Niveau cible"], ["socle", "Socle niveau 1"], ["preuve", "Preuve"],
    ["statuts", "États d'une pratique"], ["score", "Score"], ["couverture", "Couverture"], ["tendance", "En progrès, en recul"], ["corriger", "Comment corriger"]] },
  { title: "GitLab et CI/CD", terms: [["pipeline", "Pipeline"], ["runner", "Runner, pod"], ["mr", "Merge request (MR)"], ["automerge", "Automerge"], ["branche_protegee", "Branche protégée"], ["approbation", "Approbation"], ["commit_signe", "Commit signé"],
    ["rapports_ci", "Rapports de sécurité CI"], ["sast", "SAST"], ["dast", "DAST"], ["secrets", "Détection de secrets"], ["webhook", "Webhook"], ["editions", "Premium, Ultimate"]] },
  { title: "Outils du workspace", terms: [["sonarqube", "SonarQube"], ["hotspot", "Security hotspot"], ["renovate", "Renovate"], ["dependency_track", "Dependency-Track"], ["harbor", "Harbor"], ["nexus", "Nexus"], ["source_autorisee", "Source autorisée"], ["digest", "Digest"]] },
  { title: "Vulnérabilités", terms: [["cve", "CVE"], ["cvss", "CVSS"], ["ssvc", "SSVC (réponse)"], ["delai", "Délai, hors délai"], ["a_temps", "Corrigées à temps"], ["responsable", "Sans responsable"], ["registre", "Registre"], ["kev", "KEV (exploitée)"], ["epss", "EPSS"], ["certfr", "CERT-FR"], ["xss", "XSS"],
    ["transitive", "Dépendance transitive"], ["sbom", "SBOM"], ["purl", "purl"], ["brique", "Brique"], ["version_livree", "Version livrée"], ["profil", "Profil d'exposition"], ["arbitrer", "À arbitrer"], ["vex", "VEX, exception, faux positif"], ["couverture_vulns", "Couverture de l'analyse des vulnérabilités"]] },
];
const fold = (s: string) => s.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();

/** Every term of the glossary on one page, reached from the header: by theme, with a search. */
export function Glossary() {
  const [q, setQ] = useState("");
  const shown = SECTIONS.map((s) => ({ ...s, terms: s.terms.filter(([k, name]) => fold(`${name} ${GLOSSARY[k]}`).includes(fold(q.trim()))) })).filter((s) => s.terms.length);
  const count = shown.reduce((a, s) => a + s.terms.length, 0);
  return (
    <article className="glossary-page">
      <header className="page-head banner">
        <h1 tabIndex={-1}>Glossaire</h1>
        <p className="muted">Les mots de Periskope, de GitLab et de la sécurité, expliqués simplement. Le même mot veut toujours dire la même chose, ici comme dans les bulles « ? » des pages.</p>
      </header>
      <div className="glossary-tools">
        <input type="search" className="glossary-search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Chercher un mot : SBOM, socle, pipeline…" aria-label="Chercher dans le glossaire" />
        <nav aria-label="Thèmes du glossaire" className="glossary-themes">
          {SECTIONS.map((s, i) => <a key={s.title} href={`#theme-${i}`} onClick={(e) => { e.preventDefault(); document.getElementById(`theme-${i}`)?.scrollIntoView({ behavior: "smooth" }); }}>{s.title}</a>)}
        </nav>
      </div>
      <p className="sr-only" role="status">{q ? `${count} terme${count > 1 ? "s" : ""}` : ""}</p>
      {shown.length === 0 && <p className="empty">Aucun terme ne contient « {q} ».</p>}
      {shown.map((s) => { const i = SECTIONS.findIndex((x) => x.title === s.title); return (
        <section key={s.title} id={`theme-${i}`} aria-labelledby={`theme-${i}-title`} className="glossary-section">
          <h2 id={`theme-${i}-title`}>{s.title} <span className="muted small">{s.terms.length}</span></h2>
          <dl className="glossary">{s.terms.map(([k, name]) => <div key={k} id={`terme-${k}`}><dt>{name}</dt><dd>{GLOSSARY[k]}</dd></div>)}</dl>
        </section>
      ); })}
    </article>
  );
}

export function Help({ term, label }: { term: Term; label?: string }) {
  const [open, setOpen] = useState(false);
  const [at, setAt] = useState({ top: 0, left: 0 });
  const id = useId();
  const box = useRef<HTMLSpanElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: MouseEvent | KeyboardEvent) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !box.current?.contains(e.target as Node)) setOpen(false);
    };
    const hide = () => setOpen(false);
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", close);
    window.addEventListener("scroll", hide, true);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", close); window.removeEventListener("scroll", hide, true); };
  }, [open]);
  return (
    <span className="help" ref={box}>
      <button type="button" className="help-btn" aria-expanded={open} aria-controls={id} onClick={(e) => {
        // Fixed and kept inside the viewport: never clipped by a card, never widening the page.
        const r = e.currentTarget.getBoundingClientRect(), w = Math.min(320, window.innerWidth * 0.8);
        setAt({ top: r.bottom + 8, left: Math.max(8, Math.min(r.left + r.width / 2 - w / 2, window.innerWidth - w - 8)) });
        setOpen(!open);
      }}>
        <span aria-hidden="true">?</span><span className="sr-only">Aide : {label ?? term}</span>
      </button>
      {open && <span id={id} role="note" className="help-pop" style={at}>{GLOSSARY[term]}</span>}
    </span>
  );
}
