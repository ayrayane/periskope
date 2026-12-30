// Demo mode (VITE_DEMO): the real interface over a fictitious, reproducible estate of 10 GitLab instances and 100 projects.
// Check results are drawn per project, then practices, scores and coverage follow Periskope's scoring rules, so every
// screen tells the same story. Nothing leaves the browser; writes are refused (read-only demo).
import type { CveIssue, DtQuickWin, Indicators, Stage, TrackingFigures } from "../api";
import catalog from "./catalog.json";
import { certDemo } from "./cert";
import { NVD } from "./nvd";
// The updates that fix the demo's CVEs, with their commands: written by the real code (ci/demo_data.py).
import updates from "./updates.json";

type Status = "pass" | "fail" | "unknown" | "not_applicable";
type Check = (typeof catalog.checks)[number];
type ActivityStatus = "implemented" | "partial" | "not_implemented" | "unknown" | "not_applicable" | "out_of_scope";

const CHECKS = catalog.checks as Check[];
const ACTIVITIES = catalog.activities;
const BY_NAME = Object.fromEntries(ACTIVITIES.map((a) => [a.name, a]));
const TARGET = 3;

function rng(seed: number) {
  let s = seed % 2147483647 || 1;
  return () => (s = (s * 16807) % 2147483647) / 2147483647;
}

const SITES = ["Toulon", "Brest", "Lorient", "Cherbourg", "Paris", "Nantes", "Bordeaux", "Lyon", "Toulouse", "Rennes"];
const GROUPS = ["plateforme", "plateforme/ci", "plateforme/infra", "applications/web", "applications/mobile", "applications/web/front", "data", "data/pipelines", "securite", "securite/outils"];
const NAMES = ["portail", "api-gateway", "auth", "facturation", "catalogue", "reporting", "runner-images", "terraform", "helm-charts", "etl", "scanner", "mobile-app", "design-system", "notifications", "archivage"];
const DAY = 86_400_000;
// The demo lives in the present: « analysed 7 h ago » whatever the day it is opened, never a fixed date that ages the whole estate.
const NOW = Math.floor(Date.now() / 3600_000) * 3600_000;
const iso = (t: number) => new Date(t).toISOString();

export const INSTANCES = SITES.map((c, k) => ({
  slug: c.toLowerCase(), name: `GitLab ${c}`, url: `https://gitlab-${c.toLowerCase()}.example.org`, enterprise: k % 3 === 0,
  last_sync_at: iso(NOW - 7 * 3600_000), sonar: k % 2 === 0,
}));

// What the real checks say they saw, for the evidences a visitor opens first; the others say nothing rather than repeat their title.
const SEEN: Record<string, [pass: string, fail: string]> = {
  "gitlab.ci_defined": ["`.gitlab-ci.yml` au commit analysé : 4 jobs (build, test, sast, secret_detection)", "aucun `.gitlab-ci.yml` au commit analysé"],
  "gitlab.ci_recent_success": ["dernier pipeline réussi sur main il y a 2 jours", "aucun pipeline réussi sur main depuis 30 jours"],
  "gitlab.secret_detection": ["job secret_detection dans la CI fusionnée (template Jobs/Secret-Detection)", "aucun job de détection de secrets dans la CI fusionnée"],
  "gitlab.sast": ["job semgrep-sast dans la CI fusionnée", "aucun job d'analyse statique dans la CI fusionnée"],
  "gitlab.protected_branch_no_push": ["main protégée : push « Personne », merge « Mainteneurs »", "main protégée, mais push autorisé aux développeurs"],
  "gitlab.no_force_push": ["force push refusé sur main", "force push autorisé sur main"],
  "gitlab.approvals_required": ["1 approbation requise, l'auteur ne peut pas approuver sa MR", "aucune approbation requise avant merge"],
  "gitlab.pipeline_must_succeed": ["« Le pipeline doit réussir » activé", "merge possible même si le pipeline échoue"],
  "gitlab.masked_secrets": ["12 variables CI, toutes masquées", "2 variables CI non masquées : DB_PASSWORD, API_KEY"],
};
const MESSAGES: Record<Status, (c: Check) => string> = {
  pass: (c) => SEEN[c.id]?.[0] ?? "",
  fail: (c) => SEEN[c.id]?.[1] ?? "",
  unknown: (c) => (c.source === "SonarQube" ? "SonarQube non configuré pour ce workspace"
    : c.source === "Dependency-Track" ? "Dependency-Track non relié à ce workspace" : "source indisponible lors de l'analyse"),
  not_applicable: () => "sans objet pour ce projet",
};

function drawResults(quality: number, sonar: boolean, enterprise: boolean, r: () => number) {
  const results: Record<string, { status: Status; message: string; action?: string }> = {};
  for (const c of CHECKS) {
    let s: Status;
    if (c.source === "SonarQube" && !sonar) s = "unknown";
    else if (/docker|image|pinning/i.test(c.id) && r() < 0.2) s = "not_applicable";
    else if (r() < 0.06) s = "unknown";
    else s = r() < quality * (1.25 - c.level * 0.12) ? "pass" : "fail";
    results[c.id] = { status: s, message: MESSAGES[s](c), ...(s !== "pass" && c.action ? { action: c.action } : {}) };
  }
  // A pipeline that ran is a pipeline defined: the demo never contradicts itself on the first thing a visitor reads.
  if (["gitlab.ci_recent_success", "gitlab.pipeline_must_succeed"].some((id) => results[id]?.status === "pass") && results["gitlab.ci_defined"])
    results["gitlab.ci_defined"] = { status: "pass", message: MESSAGES.pass(CHECKS.find((c) => c.id === "gitlab.ci_defined")!) };
  // Ultimate instances: the better projects get their scans from a group policy, as administrators enforce them (no draw: the rest of the demo stays as it was).
  if (enterprise && quality > 0.55) for (const id of ["gitlab.secret_detection", "gitlab.sast"])
    results[id] = { status: "pass", message: "imposé hors du dépôt par la politique « Scans obligatoires » (le groupe plateforme)" };
  // As the real checks: open XSS or injections are read only from GitLab Ultimate's report, fed by a SAST or DAST scanner.
  for (const id of ["gitlab.xss_open", "gitlab.injection_open"]) {
    if (!enterprise) results[id] = { status: "unknown", message: "rapport de vulnérabilités indisponible (GitLab sans licence Ultimate)" };
    else if (results["gitlab.sast"]?.status !== "pass") results[id] = { status: "unknown", message: "aucun scanner dast/sast n'a produit de rapport récent" };
  }
  return results;
}

/** Periskope's rule: main checks decide; an unknown never counts as a failure; partial earns half a point. */
function score(results: Record<string, { status: Status }>) {
  const statuses: Record<string, { status: ActivityStatus; to_confirm: boolean }> = {};
  for (const a of ACTIVITIES) {
    const main = CHECKS.filter((c) => c.activity === a.name && results[c.id]?.status !== "not_applicable");
    if (!main.length) { statuses[a.name] = { status: CHECKS.some((c) => c.activity === a.name) ? "not_applicable" : "out_of_scope", to_confirm: false }; continue; }
    const known = main.filter((c) => results[c.id].status !== "unknown");
    const passed = known.filter((c) => results[c.id].status === "pass");
    const status: ActivityStatus = !known.length ? "unknown" : passed.length === known.length ? "implemented" : passed.length ? "partial" : "not_implemented";
    statuses[a.name] = { status, to_confirm: passed.some((c) => c.kind === "hint") };
  }
  const points: Partial<Record<ActivityStatus, number>> = { implemented: 1, partial: 0.5, not_implemented: 0 };
  const total = (names: string[]) => {
    const counted = names.filter((n) => !["not_applicable", "out_of_scope"].includes(statuses[n].status));
    const measured = counted.filter((n) => statuses[n].status !== "unknown");
    return {
      score: measured.length ? Math.round((1000 * measured.reduce((s, n) => s + (points[statuses[n].status] ?? 0), 0)) / measured.length) / 10 : null,
      coverage: counted.length ? Math.round((1000 * measured.length) / counted.length) / 10 : 0,
    };
  };
  const inTarget = ACTIVITIES.filter((a) => a.level <= TARGET).map((a) => a.name);
  const dims = [...new Set(ACTIVITIES.map((a) => a.dimension))].sort();
  return {
    statuses, ...total(inTarget),
    by_dimension: Object.fromEntries(dims.map((d) => [d, total(inTarget.filter((n) => BY_NAME[n].dimension === d)).score])),
  };
}

/** Open vulnerabilities as GitLab Ultimate counts them: the weaker the project, the more and the more severe. */
function drawVulns(weakness: number, r: () => number) {
  const n = (scale: number) => Math.floor(r() * r() * scale * weakness);
  return { critical: n(4), high: n(14), medium: n(30), low: n(25), info: n(8), unknown: n(3) };
}

const SEV = ["critical", "high", "medium", "low", "info", "unknown"] as const;
// Well-known CVEs and scanner findings: each project draws some of those its severity counts allow.
const CATALOGUE: [key: string, sev: "critical" | "high" | "medium" | "low", title: string, type: string, odds: number][] = [
  ["CVE-2021-44228", "critical", "Log4Shell : exécution de code à distance dans log4j-core", "dependency_scanning", 0.45],
  ["CVE-2022-22965", "critical", "Spring4Shell : exécution de code dans spring-beans", "dependency_scanning", 0.25],
  ["CVE-2022-42889", "critical", "Text4Shell : interpolation dangereuse dans commons-text", "dependency_scanning", 0.2],
  ["CVE-2024-3094", "critical", "Porte dérobée dans xz-utils 5.6.0 et 5.6.1", "container_scanning", 0.12],
  ["CVE-2023-44487", "high", "HTTP/2 Rapid Reset : déni de service", "dependency_scanning", 0.5],
  ["CVE-2023-4863", "high", "Dépassement de tas dans libwebp", "container_scanning", 0.35],
  ["CVE-2024-21626", "high", "runc : évasion de conteneur (Leaky Vessels)", "container_scanning", 0.3],
  ["CVE-2021-23337", "high", "Injection de commande dans lodash", "dependency_scanning", 0.3],
  ["CVE-2022-24999", "high", "Pollution de prototype dans qs", "dependency_scanning", 0.25],
  ["Mot de passe codé en dur", "high", "Mot de passe codé en dur", "secret_detection", 0.2],
  ["CVE-2023-26136", "medium", "Pollution de prototype dans tough-cookie", "dependency_scanning", 0.4],
  ["CVE-2024-28849", "medium", "follow-redirects divulgue l'en-tête Proxy-Authorization", "dependency_scanning", 0.35],
  ["Algorithme de hachage faible (MD5)", "medium", "Algorithme de hachage faible (MD5)", "sast", 0.3],
  ["CVE-2020-8908", "low", "Guava : répertoire temporaire lisible par tous", "dependency_scanning", 0.3],
  ["En-tête Content-Security-Policy absent", "low", "En-tête Content-Security-Policy absent", "dast", 0.25],
];

// What comes with a component: whoever carries the first carries these too, found the same day.
const ALSO: Record<string, [key: string, sev: "critical" | "high" | "medium" | "low", title: string][]> = {
  "CVE-2021-44228": [["CVE-2021-45046", "critical", "Log4j 2.15.0 : correctif incomplet de Log4Shell"], ["CVE-2021-45105", "high", "Déni de service par récursion dans log4j-core"],
    ["CVE-2021-44832", "medium", "Exécution de code par la configuration JDBC de log4j-core"]],
  "CVE-2020-8908": [["CVE-2016-1000027", "critical", "Désérialisation de données non sûres dans spring-web"], ["CVE-2024-22243", "high", "Redirection ouverte par une URL piégée dans spring-web"]],
};

function drawFindings(v: ReturnType<typeof drawVulns> | null, r: () => number) {
  const found = v && CATALOGUE.filter(([, sev, , , odds]) => v[sev] > 0 && r() < odds)
    .map(([key, severity, title, type]) => ({ key, cve: key.startsWith("CVE-"), severity, title, type, detected_at: iso(NOW - Math.floor(r() * 120 * DAY)) }))
    .flatMap((f) => [f, ...(ALSO[f.key] ?? []).map(([key, severity, title]) => ({ ...f, key, severity, title }))]);
  // One found this night: what « Nouvelle » is for.
  if (found?.length && found.length % 4 === 0) found[0].detected_at = iso(NOW - 9 * 3600_000);
  // The counts are those of the list, on every screen.
  if (v && found) for (const sev of SEV) v[sev] = found.filter((f) => f.severity === sev).length;
  return found;
}

type Demo = ReturnType<typeof makeProject>;
function makeProject(id: number, inst: (typeof INSTANCES)[number], n: number, groups: string[], bias: number, r: () => number) {
  const ns = groups[Math.floor(r() * groups.length)];
  const path = `${ns}/${NAMES[(n + id) % NAMES.length]}${n > 6 ? `-${n}` : ""}`;
  const never = r() < 0.08;
  const quality = Math.min(0.97, Math.max(0.08, bias + (r() - 0.5) * 0.45));
  const results = drawResults(quality, inst.sonar, inst.enterprise, r);
  const s = never ? null : score(results);
  // Analysed nightly: the last success is within a day and a half.
  const lastAt = NOW - Math.floor(r() * 1.5 * DAY) - 3600_000;
  const failed = !never && r() < 0.05;
  const vulns = never || !inst.enterprise ? null : drawVulns(1 - quality, r);
  const history = never ? [] : Array.from({ length: 6 }, (_, k) => {
    const sc = Math.max(0, Math.min(100, (s!.score ?? 0) - (5 - k) * (r() * 4) + (r() - 0.5) * 3));
    return { id: id * 100 + k, branch: "main", commit_sha: Math.floor(r() * 2 ** 48).toString(16).padStart(12, "0") + "abcd1234",
      trigger: k === 5 ? "nightly" : ["webhook", "nightly", "user"][k % 3], requested_by: k % 3 === 2 ? "demo" : null, status: "succeeded" as const,
      created_at: iso(lastAt - (5 - k) * 4 * DAY), finished_at: iso(lastAt - (5 - k) * 4 * DAY + 40_000), error: null,
      score: k === 5 ? s!.score : Math.round(sc * 10) / 10, coverage: s!.coverage };
  });
  return {
    id, instance: inst.slug, path, namespace_path: ns, default_branch: "main", target_level: TARGET,
    score: s?.score ?? null, coverage: s?.coverage ?? null, by_dimension: s?.by_dimension ?? null, statuses: s?.statuses ?? null,
    last_success_at: never ? null : iso(lastAt), last_error: failed ? "GitLab indisponible (503)" : null,
    last_run_id: never ? null : id * 100 + 5, last_status: "succeeded", results: never ? null : results, history,
    vulns, findings: drawFindings(vulns, r),
    // From the id, not the generator: the rest of the estate stays what it was.
    topics: [["prod"], ["prod"], ["prod"], ["test"], ["dev"], ["dev"], []][id % 7],
  };
}

const PROJECTS: Demo[] = (() => {
  const r = rng(7);
  const out: Demo[] = [];
  let id = 1;
  for (const inst of INSTANCES) {
    const groups = GROUPS.filter(() => r() > 0.25);
    const bias = 0.25 + r() * 0.55;
    for (let n = 0; n < 10; n++) out.push(makeProject(id++, inst, n, groups.length ? groups : ["plateforme"], bias, rng(id * 9973)));
  }
  return out;
})();

const practices = (x: Demo) => {
  if (!x.statuses) return null;
  const counted = ACTIVITIES.filter((a) => a.level <= TARGET && !["not_applicable", "out_of_scope"].includes(x.statuses![a.name].status));
  const n = (st: string) => counted.filter((a) => x.statuses![a.name].status === st).length;
  return { done: n("implemented"), partial: n("partial"), missing: n("not_implemented"), unknown: n("unknown"), counted: counted.length };
};
const vulnCoverage = (x: Demo) => {
  const sbom = x.results?.["gitlab.sbom_artifact"]?.status;
  return x.last_run_id == null ? "unmeasured" : x.vulns && SEV.some((k) => x.vulns![k] > 0) ? "reporting"
    : sbom === "fail" ? "blind" : sbom === "pass" && x.vulns ? "clean" : "unmeasured";
};
const foundation = (x: Demo) => !!x.statuses && ACTIVITIES.every((a) => a.level !== 1 || !["not_implemented", "partial", "unknown"].includes(x.statuses![a.name]?.status));
// The demo's score 30 days ago: its oldest kept analysis.
const before = (x: Demo) => x.history[0]?.score ?? null;
const trendOf = (x: Demo) => { const b = before(x); return b == null || x.score == null ? null : x.score > b + 1 ? "up" : x.score < b - 1 ? "down" : "flat"; };
const row = (x: Demo) => {
  const { results, history, statuses, findings, ...p } = x;
  return { ...p, practices: practices(x), vuln_coverage: vulnCoverage(x) };
};
const avg = (xs: number[]) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null);
const inScope = (q: URLSearchParams) => PROJECTS.filter((p) => (!q.get("instance") || p.instance === q.get("instance"))
  && (!q.get("env") || (q.get("env") === "none" ? !p.topics.length : p.topics.includes(q.get("env")!)))
  && (!q.get("namespace") || p.namespace_path === q.get("namespace") || p.namespace_path.startsWith(q.get("namespace") + "/"))
  && (!q.get("project") || p.path === q.get("project")));

// As periskope_core.roadmap: without a pipeline, what only CI proves waits for « Defined build process »; ready work first in a level.
const CI_SOURCES = new Set(["CI fusionnée", "Artefacts", "Rapport vuln."]);
function roadmap(p: Demo) {
  const todo = (n: string) => ["not_implemented", "partial"].includes(p.statuses?.[n]?.status ?? "");
  const noCi = p.results?.["gitlab.ci_defined"]?.status === "fail" && todo("Defined build process");
  return ACTIVITIES.filter((a) => a.level <= TARGET && todo(a.name)).map((a) => {
    const failed = CHECKS.filter((c) => c.activity === a.name && p.results?.[c.id]?.status === "fail");
    const blocked = noCi && a.name !== "Defined build process" && failed.length > 0 && failed.every((c) => CI_SOURCES.has(c.source)) ? ["Defined build process"] : [];
    return { activity: a.name, dimension: a.dimension, level: a.level, status: p.statuses![a.name].status, blocked_by: blocked,
      steps: failed.map((c) => ({ check: c.id, action: c.action, message: p.results![c.id].message })) };
  }).sort((a, b) => a.level - b.level || a.blocked_by.length - b.blocked_by.length || a.activity.localeCompare(b.activity));
}

// Deadlines by SSVC response (D5); Différé has none.
const SLA: Record<string, number> = { immediate: 7 * 24, out_of_cycle: 30 * 24, scheduled: 90 * 24 };
const RESP = ["immediate", "out_of_cycle", "scheduled", "deferred"];
// Demo exploitation data: Log4Shell, Text4Shell and xz-utils are in KEV; EPSS made up per CVE.
const KEV = new Set(["CVE-2021-44228", "CVE-2021-45046", "CVE-2022-42889", "CVE-2024-3094", "CVE-2023-44487"]);
const KNOWN = new Set([...CATALOGUE.map(([key]) => key), ...Object.values(ALSO).flatMap((x) => x.map(([key]) => key))]);
const epssOf = (key: string) => (KEV.has(key) ? 0.94 : key.startsWith("CVE-") && KNOWN.has(key) ? [0.94, 0.002, 0.31, 0.05, 0.0004, 0.12][[...key].reduce((a, c) => a + c.charCodeAt(0), 0) % 6] : null);
type Finding = { key: string; severity: string; detected_at: string; type?: string };
// The SQL's SSVC, on the demo: exploitation (KEV, EPSS), exposure (prod or no environment), automatable (the RCE-like CVEs) or critical.
const AUTOMATABLE = new Set(["CVE-2021-44228", "CVE-2022-22965", "CVE-2022-42889", "CVE-2023-44487"]);
const responseOf = (f: Finding, topics: string[]) => {
  const exposed = topics.includes("prod") || !topics.some((t) => t === "test" || t === "dev");
  const strong = f.severity === "critical" || AUTOMATABLE.has(f.key), e = epssOf(f.key) ?? 0;
  if (KEV.has(f.key)) return exposed ? "immediate" : "out_of_cycle";
  if (f.severity === "info" || f.severity === "unknown") return "deferred";
  if (e >= 0.1) return exposed && strong ? "immediate" : exposed ? "out_of_cycle" : "scheduled";
  return exposed && strong ? "out_of_cycle" : exposed ? "scheduled" : "deferred";
};
/** A project's open findings with what holds for each there: the same figures on every screen. */
const openOf = (x: Demo) => (x.findings ?? []).map((f) => { const h = held(x, f); return { f, ...h, late: !!h.deadline_at && Date.parse(h.deadline_at) < Date.now() }; });
function vulnSummary(items: Demo[]) {
  const measured = items.filter((x) => x.vulns);
  if (!measured.length) return null;
  const sums = Object.fromEntries(SEV.map((k) => [k, measured.reduce((s, x) => s + x.vulns![k], 0)])) as Record<(typeof SEV)[number], number>;
  const exposed = measured.filter((x) => x.vulns!.critical + x.vulns!.high > 0)
    .sort((a, b) => b.vulns!.critical - a.vulns!.critical || b.vulns!.high - a.vulns!.high || a.path.localeCompare(b.path)).slice(0, 5)
    .map(({ instance, path, vulns }) => ({ instance, path, vulns: vulns! }));
  const found = measured.flatMap(openOf);
  const overdue = Object.fromEntries(Object.keys(SLA).map((k) => [k, found.filter((o) => o.response === k && o.late).length]));
  const byResponse = Object.fromEntries(RESP.map((k) => [k, found.filter((o) => o.response === k).length]));
  return { ...sums, total: SEV.reduce((s, k) => s + sums[k], 0), projects: measured.length, exposed, sla_hours: SLA, overdue, dated: found.length,
    by_response: byResponse, kev: found.filter(({ f }) => KEV.has(f.key)).length };
}

class DemoError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

// « Corriger dans GitLab » in the demo: real previews of a few fixes, an apply that changes nothing.
const DEMO_FIXES: Record<string, { kind: "setting" | "mr"; label: string; preview: object }> = {
  "gitlab.pipeline_must_succeed": { kind: "setting", label: "Exiger un pipeline réussi avant le merge", preview: {
    summary: "Exiger un pipeline réussi avant le merge.", changes: [{ what: "Merge avec un pipeline en échec", before: "possible", after: "bloqué" }] } },
  "gitlab.protected_branch_no_push": { kind: "setting", label: "Fermer le push direct", preview: {
    summary: "Protéger « main » : plus aucun push direct, les changements passent par des merge requests.",
    changes: [{ what: "Push direct sur main", before: "push direct : Maintainers", after: "personne (merge : Maintainers)" }] } },
  "gitlab.secret_detection": { kind: "mr", label: "Ajouter la détection de secrets", preview: {
    summary: "Ajouter le job GitLab Secret Detection au pipeline.",
    files: [{ path: ".gitlab/ci/periskope-security.yml", content: "include:\n  # periskope: gitlab.secret_detection\n  - template: Jobs/Secret-Detection.gitlab-ci.yml\n" },
      { path: ".gitlab-ci.yml", content: "include:\n  - local: .gitlab/ci/periskope-security.yml\nstages: [build, test]\n…" }] } },
  "repo.patch_policy": { kind: "mr", label: "Ajouter SECURITY.md", preview: {
    summary: "Ajouter une politique de correctifs (SECURITY.md).",
    files: [{ path: "SECURITY.md", content: "# Politique de sécurité\n\nSignalez une faille à l'équipe via un ticket confidentiel.\nLes failles critiques sont corrigées sous 7 jours, les hautes sous 30 jours.\n" }] } },
};

function demoFix(instance: string, path: string, check: string | undefined, preview: boolean): unknown {
  const proj = PROJECTS.find((x) => x.instance === instance && x.path === path);
  if (!proj) throw new DemoError(404, "Ce projet n'existe pas dans la démo.");
  if (!check) return { enabled: true, can_fix: true, connected: true, items: Object.entries(DEMO_FIXES)
    .filter(([id]) => proj.results?.[id]?.status === "fail").map(([id, f]) => ({ check: id, kind: f.kind, label: f.label, needs: null })) };
  const f = DEMO_FIXES[check];
  if (!f) throw new DemoError(404, "Pas de correction automatique pour cette preuve.");
  if (preview) return f.preview;
  return f.kind === "mr" ? { done: "Démo : la merge request aurait été ouverte avec votre compte GitLab. Rien n'a été modifié." }
    : { done: "Démo : le réglage aurait été appliqué avec votre compte GitLab. Rien n'a été modifié." };
}

// Dependency-Track in the demo: the projects of the first group with findings are bricks of delivered versions (projects tagged « version-livree »).
const DT_TYPES = new Set(["dependency_scanning", "container_scanning"]);
const BRICKS = PROJECTS.filter((x) => x.findings?.some((f) => DT_TYPES.has(f.type)) && x.instance === PROJECTS[0].instance).slice(0, 9);
const TREES = [
  { uuid: "t-prod", name: "CMS 5.2.0", env: null as string | null, active: true, minor: 4 }, { uuid: "t-test", name: "CMS 5.3.0", env: null, active: true, minor: 5 },
  { uuid: "t-520", name: "Portail 2.0", env: null, active: true, minor: 4 }, { uuid: "t-510", name: "CMS 5.1.0", env: null, active: false, minor: 2 },
];
/** The bricks of a delivered version; « Portail 2.0 » holds only projects without anything urgent: the version that may be shipped. */
const bricksOf = (t: (typeof TREES)[number]): Demo[] => (t.uuid === "t-520" ? CALM() : BRICKS);
const CALM = () => PROJECTS.filter((x) => x.instance === PROJECTS[0].instance && x.findings && !BRICKS.includes(x)).concat(BRICKS)
  .filter((x) => x.findings!.some((f) => DT_TYPES.has(f.type)) && sbom(x) && openOf(x).every((o) => o.response !== "immediate" && !o.late)).slice(0, 3);
const treesOf = (x: Demo) => TREES.filter((t) => t.active && bricksOf(t).includes(x));
const brickName = (x: Demo) => x.path.split("/").at(-1)!;
const versionOf = (x: Demo, t: (typeof TREES)[number]) => `${1 + (x.id % 3)}.${t.minor}.${x.id % 4}`;
// What DT finds in a brick of a tree: its dependency findings; test has fixed the most severe one; 5.1.0 still carries an older one.
const dtFindings = (x: Demo, t: (typeof TREES)[number]) => {
  const own = (x.findings ?? []).filter((f) => DT_TYPES.has(f.type));
  return t.uuid === "t-test" ? own.slice(1) : t.uuid === "t-510" ? [...own, { key: "CVE-2022-22965", cve: true, severity: "critical", title: "Spring4Shell : exécution de code dans spring-beans", type: "dependency_scanning", detected_at: iso(NOW - 300 * DAY) }] : own;
};
const dtTrees = (x: Demo) => { const t = treesOf(x); return t.length ? t.map((v) => v.name) : null; };
const sbom = (x: Demo) => x.id % 5 !== 0;
const byTag = (x: Demo) => x.id % 7 === 2;
const noPurl = (x: Demo) => x.id % 4;
function dtBricksOf(x: Demo) {
  const trees = treesOf(x);
  return trees.length ? trees.map((t) => ({ tree: t.name, env: t.env, uuid: `${t.uuid}-${x.id}`, version: versionOf(x, t),
    sbom: sbom(x), by_tag: t.uuid === "t-prod" && byTag(x), components: sbom(x) ? 120 + x.id % 90 : null, no_purl: sbom(x) ? noPurl(x) : null })) : null;
}
/** The component a CVE is found in, and the update that removes it. */
type DemoUpdate = Pick<DtQuickWin, "component" | "version" | "latest" | "target" | "beyond" | "major" | "recipe"> & { keys: Pick<DtQuickWin["keys"][number], "key" | "fix" | "fixed_in" | "gone">[]; asked: Record<string, Partial<DemoUpdate>> };
const UPDATES = updates as unknown as DemoUpdate[];
const updateOf = (key: string) => UPDATES.find((u) => u.keys.some((k) => k.key === key));
const where = (x: Demo, t: (typeof TREES)[number], f: { key: string }) => `${brickName(x)} ${versionOf(x, t)} · ${updateOf(f.key)?.component}@${updateOf(f.key)?.version}`;
function dtVersion(t: (typeof TREES)[number], bricks = bricksOf(t)) {
  const found = new Map<string, { key: string; cve: boolean; title: string; severity: string; response: string; deadline_at: string | null; kev: boolean; epss: number | null; where: string[] }>();
  for (const x of bricks) for (const f of dtFindings(x, t)) {
    // As everywhere else: the project's own response and deadline, the most urgent of its bricks.
    const h = held(x, f), g = found.get(f.key) ?? { key: f.key, cve: f.cve, title: f.title, severity: f.severity, ...h, kev: KEV.has(f.key), epss: epssOf(f.key), where: [] };
    if (RESP.indexOf(h.response) < RESP.indexOf(g.response)) g.response = h.response;
    if (h.deadline_at && (!g.deadline_at || h.deadline_at < g.deadline_at)) g.deadline_at = h.deadline_at;
    g.where.push(where(x, t, f));
    found.set(f.key, g);
  }
  return [...found.values()].sort((a, b) => RESP.indexOf(a.response) - RESP.indexOf(b.response) || SEV.indexOf(a.severity as (typeof SEV)[number]) - SEV.indexOf(b.severity as (typeof SEV)[number]) || a.key.localeCompare(b.key));
}
const treeOf = (uuid: string | null) => {
  const t = TREES.find((x) => x.uuid === uuid);
  if (!t) throw new DemoError(404, "Version introuvable.");
  return t;
};
const treeRow = (t: (typeof TREES)[number]) => ({ uuid: t.uuid, name: t.name, env: t.env, active: t.active, synced_at: iso(NOW - 1800_000) });
const EXCEPTIONS = () => BRICKS.slice(0, 3).map((x, i) => ({ key: ["CVE-2023-26136", "CVE-2020-8908", "CVE-2024-28849"][i], title: null, severity: (["medium", "low", "medium"] as const)[i],
  kind: "exception", state: "EXPLOITABLE", justification: null, response: "WILL_NOT_FIX", detail: ["Correctif bloqué par le fournisseur, contournement en place (proxy)", "Répertoire temporaire jamais utilisé en prod", "Risque accepté jusqu'à la migration de la brique"][i],
  analysed_at: iso(NOW - [120, 40, 100][i] * DAY), expires_on: iso(NOW + [-30, 50, -10][i] * DAY).slice(0, 10), expired: [true, false, true][i], brick: brickName(x), version: versionOf(x, TREES[0]), tree: "CMS 5.2.0", instance: x.instance, path: x.path }));
const NOT_CONCERNED = () => BRICKS.slice(2, 5).map((x, i) => ({ key: ["CVE-2023-4863", "CVE-2021-23337", "CVE-2022-24999"][i], title: null, severity: "high", kind: "not_concerned", state: "NOT_AFFECTED",
  justification: ["CODE_NOT_REACHABLE", "CODE_NOT_PRESENT", "PROTECTED_AT_PERIMETER"][i], response: null, detail: ["libwebp présente dans l'image de base, jamais chargée", "Fonction template() non utilisée", "Parseur exposé derrière le proxy qui filtre"][i],
  analysed_at: iso(NOW - (10 + 20 * i) * DAY), expires_on: null, expired: null, brick: brickName(x), version: versionOf(x, TREES[0]), tree: "CMS 5.2.0", instance: x.instance, path: x.path }));

function dtRoute(p: string, q: URLSearchParams): unknown {
  if (p === "/dt/work") {
    const mine = BRICKS.filter((x) => inScope(q).includes(x));
    const ref = (x: Demo) => ({ uuid: `t-prod-${x.id}`, name: brickName(x), version: versionOf(x, TREES[0]), components: 120 + x.id % 90, no_purl: noPurl(x), tree: "CMS 5.2.0", instance: x.instance, path: x.path });
    return { configured: true, synced_at: iso(NOW - 1800_000), no_sbom: mine.filter((x) => !sbom(x)).map(ref), by_tag: mine.filter(byTag).map(ref),
      no_purl: mine.filter((x) => sbom(x) && noPurl(x)).map(ref), expired_exceptions: EXCEPTIONS().filter((e) => e.expired && mine.some((x) => x.path === e.path)).length,
      stale_sources: [{ name: "NVD", completed_at: iso(Date.now() - 4 * DAY), via: "dependency-track" }] };
  }
  if (p === "/dt/versions") return TREES.filter((t) => bricksOf(t).some((x) => inScope(q).includes(x))).map((t) => {
    const bricks = bricksOf(t).filter((x) => inScope(q).includes(x)), f = dtVersion(t, bricks);
    return { ...treeRow(t), bricks: bricks.length, partial: bricks.length < bricksOf(t).length, no_sbom: bricks.filter((x) => !sbom(x)).length, open: f.length, immediate: f.filter((x) => x.response === "immediate").length,
      overdue: f.filter((x) => x.deadline_at && Date.parse(x.deadline_at) < Date.now()).length, expired: EXCEPTIONS().filter((e) => e.expired && e.tree === t.name && bricks.some((x) => x.path === e.path)).length };
  });
  const one = /^\/dt\/versions\/(.+)$/.exec(p);
  if (one) {
    const t = treeOf(one[1]);
    return { tree: treeRow(t), findings: dtVersion(t), bricks: bricksOf(t).map((x) => ({ uuid: `${t.uuid}-${x.id}`, name: brickName(x), version: versionOf(x, t), active: t.active, sbom: sbom(x),
      by_tag: t.uuid === "t-prod" && byTag(x), components: sbom(x) ? 120 + x.id % 90 : null, no_purl: sbom(x) ? noPurl(x) : null, instance: x.instance, path: x.path })) };
  }
  if (p === "/dt/compare") {
    const a = treeOf(q.get("a")), b = treeOf(q.get("b")), fa = dtVersion(a), fb = dtVersion(b);
    const ka = new Set(fa.map((x) => x.key)), kb = new Set(fb.map((x) => x.key));
    return { a: treeRow(a), b: treeRow(b), bricks: BRICKS.filter((x) => versionOf(x, a) !== versionOf(x, b)).map((x) => ({ name: brickName(x), a: versionOf(x, a), b: versionOf(x, b) })),
      only_a: fa.filter((x) => !kb.has(x.key)), only_b: fb.filter((x) => !ka.has(x.key)), both: fb.filter((x) => ka.has(x.key)) };
  }
  const cve = /^\/dt\/cve\/(.+)$/.exec(p);
  if (cve) {
    const key = cve[1], places: Record<string, unknown>[] = [], fixed: Record<string, unknown>[] = [], ledger: Record<string, unknown>[] = [];
    for (const t of TREES) for (const x of bricksOf(t)) {
      const f = dtFindings(x, t).find((v) => v.key === key);
      if (t.uuid === "t-520" && !f) continue;
      const row = { tree: t.name, env: t.env, tree_active: t.active, brick: brickName(x), version: versionOf(x, t), active: true };
      const up = updateOf(key), k = up?.keys.find((v) => v.key === key);
      if (f) places.push({ ...row, tree_uuid: t.uuid, instance: x.instance, path: x.path, component_name: up?.component, component_version: up?.version,
        fix: k?.fix, fixed_in: k?.fixed_in, major: up?.major, title: f.title, severity: f.severity, vector: null, kev: KEV.has(key), epss: epssOf(key),
        state: t.uuid === "t-prod" && x === BRICKS[0] ? "IN_TRIAGE" : null, analysis_response: t.uuid === "t-prod" && x === BRICKS[0] ? "UPDATE" : null,
        justification: null, detail: t.uuid === "t-prod" && x === BRICKS[0] ? `Version corrigée en qualification (${up?.component.split(":").at(-1)} ${up?.target ?? "à jour"})` : null,
        analysed_at: t.uuid === "t-prod" && x === BRICKS[0] ? iso(NOW - 2 * DAY) : null, expires_on: null, attributed_at: f.detected_at, status: "open", response: responseOf(f, t.uuid === "t-test" ? ["test"] : ["prod"]) });
      else if (places.some((pl) => pl.brick === brickName(x)) || BRICKS.some((y) => y === x && (y.findings ?? []).some((v) => v.key === key))) fixed.push(row);
    }
    // The other projects: Dependency-Track follows their latest SBOM, in no delivered version.
    for (const x of PROJECTS.filter((y) => !treesOf(y).length)) for (const f of (x.findings ?? []).filter((v) => v.key === key && DT_TYPES.has(v.type))) {
      const up = updateOf(key), k = up?.keys.find((v) => v.key === key);
      places.push({ tree: "Dependency-Track (hors version livrée)", env: "none", tree_active: true, tree_uuid: null, brick: brickName(x), version: versionOf(x, TREES[0]), active: true, instance: x.instance, path: x.path,
        component_name: up?.component, component_version: up?.version, fix: k?.fix, fixed_in: k?.fixed_in, major: up?.major, title: f.title, severity: f.severity, vector: null, kev: KEV.has(key), epss: epssOf(key),
        state: null, analysis_response: null, justification: null, detail: null, analysed_at: null, expires_on: null, attributed_at: f.detected_at, status: "open", response: held(x, f).response });
    }
    for (const x of PROJECTS) for (const f of x.findings ?? []) if (f.key === key) ledger.push({ instance: x.instance, path: x.path, opened_at: f.detected_at, closed_at: null, ...held(x, f) });
    for (const x of PROJECTS) for (const c of closedOf(x)) if (c.key === key) { const l = closing(c); ledger.push({ instance: x.instance, path: x.path, opened_at: iso(l.opened), closed_at: c.closed_at, fixed: true, response: l.response, deadline_at: iso(l.deadline) }); }
    if (key === "CVE-2022-22965") ledger.push({ instance: BRICKS[0].instance, path: BRICKS[0].path, opened_at: iso(NOW - 300 * DAY), closed_at: iso(NOW - 250 * DAY), response: "immediate", deadline_at: iso(NOW - 293 * DAY) });
    if (!places.length && !ledger.length) throw new DemoError(404, "CVE introuvable.");
    return { key, nvd: NVD[key] ?? null, places, fixed_in: fixed, ledger, issues: ISSUES.filter((x) => x.key === key), issue_instances: [...new Set(ledger.map((l) => l.instance))] };
  }
  if (p === "/dt/quickwins") {
    // One line per component, for the projects in scope that carry it: as the API, the most urgent first.
    const rank = (r: string) => RESP.indexOf(r), asked = q.get("key") ?? "";
    // Asked about one CVE: its own urgency and projects, not those of the others the update removes.
    const carry = (x: Demo, u: DemoUpdate) => (x.findings ?? []).filter((f) => (asked ? f.key === asked : u.keys.some((k) => k.key === f.key)));
    return UPDATES.filter((u) => !asked || u.keys.some((k) => k.key === asked)).map((x) => {
      // About one CVE, the version that removes it, even when a nearer one removes others; else about those this update removes.
      const u = { ...x, ...x.asked[asked] };
      const about = (key: string) => (asked ? key === asked : u.keys.some((k) => k.key === key && (k.gone || !u.target)));
      const projects = inScope(q).filter((x) => carry(x, u).length).map((x) => {
        const all = carry(x, u).map((f) => ({ key: f.key, ...held(x, f) })).sort((a, b) => rank(a.response) - rank(b.response));
        const issue = ISSUES.find((i) => i.instance === x.instance && i.path === x.path && about(i.key));
        return { instance: x.instance, path: x.path, brick: brickName(x), key: (all.find((f) => about(f.key)) ?? all[0]).key, response: all[0].response, deadline_at: all.map((f) => f.deadline_at).filter(Boolean).sort()[0] ?? null,
          issue: issue ? shownIssue(issue) : null, can_issue: true };
      }).sort((a, b) => rank(a.response) - rank(b.response) || (a.deadline_at ?? "9").localeCompare(b.deadline_at ?? "9"));
      const keys = u.keys.map((k) => ({ ...k, severity: CATALOGUE.find(([key]) => key === k.key)?.[1] ?? Object.values(ALSO).flat().find(([key]) => key === k.key)![1], exploited: KEV.has(k.key) }))
        .sort((a, b) => Number(b.exploited) - Number(a.exploited) || SEV.indexOf(a.severity) - SEV.indexOf(b.severity));
      return { ...u, keys, projects, project_count: projects.length, cves: keys.length, exploited: keys.filter((k) => k.exploited).length, critical: keys.filter((k) => k.severity === "critical").length, high: keys.filter((k) => k.severity === "high").length,
        fixed: keys.filter((k) => k.gone).length, no_fix: 0, response: projects[0]?.response, deadline_at: projects.map((x) => x.deadline_at).filter(Boolean).sort()[0] ?? null };
    }).filter((u) => u.projects.length).sort((a, b) => rank(a.response) - rank(b.response) || (a.deadline_at ?? "9").localeCompare(b.deadline_at ?? "9"));
  }
  if (p === "/dt/exceptions") return { exceptions: EXCEPTIONS().sort((a, b) => a.expires_on.localeCompare(b.expires_on)), not_concerned: NOT_CONCERNED() };
  if (p === "/indicators") return { months: byMonth(linesOf(inScope(q))), sbom: { bricks: BRICKS.length, with_sbom: BRICKS.filter(sbom).length }, exceptions: { active: 1, expired: 2 } };
  if (p === "/dt/components") return componentUse(q);
  return undefined;
}

// The CERT's screens work in the demo: profiles and decisions change for the visit, in memory.
const CERT = certDemo({ projects: PROJECTS, kev: KEV, epssOf, responseOf, now: NOW });
type DemoIssue = CveIssue & { instance: string; path: string; key: string };
const PEOPLE = ["alice.martin", "karim.benali", "lea.dupuis", "tom.girard", "nadia.roux"];
/** The issues already opened, one per update of a project, with who holds them: from the ids, the same on every screen and every visit. */
const ISSUES: DemoIssue[] = PROJECTS.flatMap((x) => UPDATES.flatMap((u, n) => {
  const mine = (x.findings ?? []).filter((f) => u.keys.some((k) => k.key === f.key && (k.gone || !u.target))), draw = (x.id * 7 + n * 13) % 20;
  if (!mine.length || draw < 9) return [];
  const iid = 3 + ((x.id * 11 + n * 17) % 60), who = PEOPLE[(x.id + n) % PEOPLE.length];
  return mine.map((f) => ({ instance: x.instance, path: x.path, key: f.key, iid, url: `https://gitlab-${x.instance}.example.org/${x.path}/-/issues/${iid}`,
    state: draw === 19 ? "closed" as const : "opened" as const, assignees: draw < 12 ? [] : [who], mrs: draw > 15 && draw < 19 ? 1 : 0 }));
}));
const issueOf = (x: Demo, key: string) => ISSUES.find((i) => i.instance === x.instance && i.path === x.path && i.key === key);
const shownIssue = ({ iid, url, state, assignees, mrs }: DemoIssue): CveIssue => ({ iid, url, state, assignees, mrs });
const stageOf = (i?: CveIssue): Stage => (!i ? "none" : i.state === "closed" ? "closed" : i.mrs ? "mr" : i.assignees?.length ? "taken" : "open");

/** A line of the ledger: a CVE in a project, from its detection to its correction. */
type Line = { x: Demo; key: string; opened: number; closed: number | null; response: string; deadline: number | null };
/** What each project corrected before the last month, faster as the months go by. */
function past(x: Demo): Line[] {
  return !x.findings ? [] : Array.from({ length: 4 + (x.id % 6) }, (_, i) => {
    const h = (x.id * 37 + i * 101) % 997, closed = NOW - (31 + (h % 150)) * DAY, response = RESP[h % 7 === 0 ? 0 : h % 3 === 0 ? 1 : 2], allowed = SLA[response] * 3_600_000;
    const took = allowed * (0.25 + ((h % 100) / 100) * (0.7 + (NOW - closed) / (220 * DAY)));
    return { x, key: `past-${x.id}-${i}`, opened: closed - took, closed, response, deadline: closed - took + allowed };
  });
}
const linesOf = (items: Demo[]): Line[] => items.flatMap((x) => [
  ...openOf(x).map(({ f, response, deadline_at }) => ({ x, key: f.key, opened: Date.parse(f.detected_at), closed: null, response, deadline: deadline_at ? Date.parse(deadline_at) : null })),
  ...closedOf(x).map((c) => ({ x, key: c.key, ...closing(c) })), ...past(x)]);
/** When a CVE corrected lately had opened, and its deadline: exploited, it had seven days. */
function closing(c: { key: string; closed_at: string; on_time: boolean }) {
  const closed = Date.parse(c.closed_at), response = KEV.has(c.key) ? "immediate" : "out_of_cycle", days = SLA[response] / 24, took = days * (c.on_time ? 0.6 : 1.3);
  return { closed, opened: closed - took * DAY, response, deadline: closed + (days - took) * DAY };
}
const lateNow = (l: Line) => l.closed == null && l.deadline != null && l.deadline < Date.now();
/** The API's figures (periskope_db.tracking.figures), on the demo's lines. */
function figures(lines: Line[]): TrackingFigures {
  const count = (keep: (l: Line) => unknown) => lines.filter(keep).length, month = NOW - 30 * DAY, quarter = NOW - 90 * DAY;
  const was = (l: Line) => l.opened < month && (l.closed == null || l.closed >= month), fixed = lines.filter((l) => l.closed != null && l.closed >= quarter);
  const hot = lines.filter((l) => l.closed == null && (l.response === "immediate" || lateNow(l))), now = fixed.filter((l) => l.response === "immediate");
  const stages: Record<Stage, number> = { none: 0, open: 0, taken: 0, mr: 0, closed: 0, unread: 0 };
  for (const l of hot) stages[stageOf(issueOf(l.x, l.key))]++;
  const oldest = Math.min(...lines.filter(lateNow).map((l) => l.deadline!));
  return { open: count((l) => l.closed == null), immediate: count((l) => l.closed == null && l.response === "immediate"), overdue: count(lateNow), oldest: Number.isFinite(oldest) ? iso(oldest) : null,
    open_before: count(was), overdue_before: count((l) => was(l) && l.deadline != null && l.deadline < month), opened: count((l) => l.opened >= month), fixed: count((l) => l.closed != null && l.closed >= month),
    due: fixed.filter((l) => l.deadline != null).length + count(lateNow), on_time: fixed.filter((l) => l.deadline != null && l.closed! <= l.deadline).length,
    immediate_fixed: now.length, immediate_days: now.reduce((d, l) => d + (l.closed! - l.opened) / DAY, 0), stages };
}
function byMonth(lines: Line[]): Indicators["months"] {
  return Array.from({ length: 6 }, (_, k) => {
    const d = new Date(NOW), start = Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 5 + k, 1), next = Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - 4 + k, 1), end = Math.min(next, Date.now());
    const fixed = lines.filter((l) => l.closed != null && l.closed >= start && l.closed < next), still = lines.filter((l) => l.opened < end && (l.closed == null || l.closed >= end));
    const of = (r: string) => fixed.filter((l) => l.response === r), speed = (r: string) => { const v = avg(of(r).map((l) => (l.closed! - l.opened) / DAY)); return v == null ? null : Math.round(v * 10) / 10; };
    return { month: iso(start).slice(0, 10), opened: lines.filter((l) => l.opened >= start && l.opened < next).length, fixed: fixed.length, open_stock: still.length, overdue_stock: still.filter((l) => l.deadline != null && l.deadline < end).length,
      immediate_fixed: of("immediate").length, immediate_on_time: of("immediate").filter((l) => l.closed! <= l.deadline!).length, days: Object.fromEntries(RESP.map((r) => [r, speed(r)])) };
  });
}
function trackingRoute(p: string, q: URLSearchParams): unknown {
  const items = inScope(q);
  if (p === "/tracking") {
    const inst = q.get("instance"), ns = q.get("namespace"), rows = new Map<string, Demo[]>();
    const child = (x: Demo) => (!inst ? x.instance : !ns ? x.namespace_path.split("/")[0] : x.namespace_path === ns ? "" : x.namespace_path.slice(ns.length + 1).split("/")[0]);
    const alone = !!inst && items.every((x) => child(x) === "");
    for (const x of items.filter((y) => y.findings)) { const k = alone ? x.path : child(x); rows.set(k, [...(rows.get(k) ?? []), x]); }
    const all = [...rows].map(([key, xs]) => ({ key, ...figures(linesOf(xs)) })).sort((a, b) => b.overdue - a.overdue || b.immediate - a.immediate || b.open - a.open || a.key.localeCompare(b.key));
    return { level: !inst ? "instance" : alone ? "project" : "group", since: all.length ? iso(NOW - 210 * DAY) : null, followed_a_month: true, total: figures(linesOf(items)), rows: all, row_count: all.length };
  }
  if (p === "/tracking/urgent") {
    const who = q.get("who"), offset = Number(q.get("offset") ?? 0), limit = Number(q.get("limit") ?? 50);
    const rows = items.flatMap((x) => openOf(x).filter((o) => o.late || (!q.get("late") && o.response === "immediate")).map((o) => { const issue = issueOf(x, o.f.key); return { instance: x.instance, path: x.path, key: o.f.key, title: o.f.title, response: o.response,
      opened_at: o.f.detected_at, deadline_at: o.deadline_at, stage: stageOf(issue), issue: issue ? shownIssue(issue) : null, can_issue: true }; }))
      .filter((r) => !who || r.stage === who || (who === "nobody" && ["none", "open", "closed"].includes(r.stage))).sort((a, b) => (a.deadline_at ?? "9").localeCompare(b.deadline_at ?? "9") || a.path.localeCompare(b.path) || a.key.localeCompare(b.key));
    return { items: rows.slice(offset, offset + limit), next_offset: offset + limit < rows.length ? offset + limit : null };
  }
  throw new DemoError(403, "Les exports sont désactivés dans la démo.");
}

// The components of what runs: those the updates are about where their CVEs are found, and common ones elsewhere.
const COMMON: [name: string, version: string, holds: (x: Demo) => boolean][] = [
  ["org.apache.logging.log4j:log4j-core", "2.24.3", (x) => x.id % 3 === 0], ["org.apache.logging.log4j:log4j-api", "2.24.3", (x) => x.id % 3 === 0], ["org.slf4j:slf4j-api", "2.0.16", (x) => x.id % 3 === 0],
  ["com.fasterxml.jackson.core:jackson-databind", "2.17.2", (x) => x.id % 3 === 0], ["org.springframework:spring-core", "6.1.14", (x) => x.id % 6 === 0], ["openssl", "3.0.15-1~deb12u1", (x) => x.id % 2 === 0],
  ["openssl", "3.3.2-r0", (x) => x.id % 5 === 0], ["zlib", "1.3.1-r2", (x) => x.id % 5 === 0], ["xz-utils", "5.4.1-0.2", (x) => x.id % 2 === 0], ["react", "18.3.1", (x) => x.id % 4 === 1], ["axios", "1.7.9", (x) => x.id % 4 === 1], ["express", "4.21.2", (x) => x.id % 8 === 1],
];
function componentUse(q: URLSearchParams) {
  const words = (q.get("q") ?? "").toLowerCase().split(/[\s@:/]+/).filter(Boolean), items = inScope(q), read = items.filter((x) => x.findings && sbom(x));
  const parts = [...UPDATES.map((u) => [u.component, u.version ?? "", (x: Demo) => (x.findings ?? []).some((f) => u.keys.some((k) => k.key === f.key))] as const),
    ...COMMON.filter(([name]) => !UPDATES.some((u) => u.component === name)), ...COMMON.filter(([name]) => UPDATES.some((u) => u.component === name)).map(([name, version, holds]) => [name, version, (x: Demo) => holds(x) && !(x.findings ?? []).some((f) => UPDATES.some((u) => u.component === name && u.keys.some((k) => k.key === f.key)))] as const)];
  const found = parts.filter(([name, version]) => words.length && words.every((w) => `${name} ${version}`.toLowerCase().includes(w))).map(([name, version, holds]) => {
    const where = read.filter(holds);
    return { name, version, cves: UPDATES.find((u) => u.component === name && u.version === version)?.keys.length ?? 0, places: where.length,
      projects: where.slice(0, 50).map((x) => ({ instance: x.instance, path: x.path, brick: brickName(x), version: versionOf(x, TREES[0]), trees: dtTrees(x)?.join(", ") ?? "Dependency-Track (hors version livrée)" })) };
  }).filter((c) => c.places);
  const flawed = (name: string) => found.some((c) => c.name === name && c.cves > 0), exact = (name: string) => name.toLowerCase().split(/[:/]/).includes(words[0]);
  return { read: read.length, blind: items.length - read.length, projects: new Set(found.flatMap((c) => c.projects.map((p) => `${p.instance}/${p.path}`))).size, count: found.length,
    items: found.sort((a, b) => Number(exact(b.name)) - Number(exact(a.name)) || Number(flawed(b.name)) - Number(flawed(a.name)) || a.name.localeCompare(b.name) || Number(b.cves > 0) - Number(a.cves > 0) || b.version.localeCompare(a.version, undefined, { numeric: true })) };
}
/** What a project corrected lately: one or two CVEs others still carry. */
const closedOf = (x: Demo) => !x.findings ? [] : CATALOGUE.filter(([key]) => key.startsWith("CVE-") && !x.findings!.some((f) => f.key === key)).slice(x.id % 5, (x.id % 5) + 1 + (x.id % 2))
  .map(([key], i) => ({ key, closed_at: iso(NOW - (2 + (x.id % 9) + 8 * i) * DAY), on_time: (x.id + i) % 4 !== 0 }));
/** What holds for a finding of a project once the cyber cell's decisions apply: the response, and the deadline it sets. */
function held(x: Demo, f: Finding & { title: string }) {
  const { response } = CERT.final(x, f), h = SLA[response];
  return { response, deadline_at: h ? iso(Date.parse(f.detected_at) + h * 3_600_000) : null };
}
const CERT_PATHS = /^\/(cert\/|cves\/|profiles|profile-assignments|decisions\/)/;

function route(path: string, method: string, body: Record<string, unknown> = {}): unknown {
  const u = new URL(path, "https://demo.invalid");
  const q = u.searchParams;
  const p = decodeURIComponent(u.pathname);
  const fix = /^\/projects\/([^/]+)\/(.+?)\/fixes(?:\/([^/]+?)(\/preview)?)?$/.exec(p);
  if (fix) return demoFix(fix[1], fix[2], fix[3], !!fix[4]);
  const issue = /^\/projects\/([^/]+)\/(.+?)\/cve\/([^/]+)\/issue$/.exec(p);
  if (issue && method === "POST") {
    // As GitLab would answer: the issue is shown at once, kept for the session.
    const made = ISSUES.find((x) => x.instance === issue[1] && x.path === issue[2] && x.key === issue[3]);
    if (made) return { ...made, existing: true };
    // One issue for every CVE the same update removes.
    const iid = 1 + Math.max(...ISSUES.map((x) => x.iid));
    const created: DemoIssue = { instance: issue[1], path: issue[2], key: issue[3], iid, state: "opened", assignees: [], mrs: 0, url: `https://gitlab-${issue[1]}.example.org/${issue[2]}/-/issues/${iid}` };
    // Theirs too: the other CVEs this update removes.
    const u = updateOf(issue[3]), w = { ...u, ...u?.asked[issue[3]] };
    for (const key of new Set([issue[3], ...(w.keys ?? []).filter((k) => k.gone || !w.target).map((k) => k.key)])) ISSUES.push({ ...created, key });
    return { ...created, existing: false };
  }
  if (CERT_PATHS.test(p)) {
    try {
      return CERT.route(p, method, body);
    } catch (e) {
      throw new DemoError((e as { status?: number }).status ?? 500, (e as Error).message);
    }
  }
  if (method !== "GET") throw new DemoError(403, "Démo en lecture seule : aucune analyse ni modification n'est possible ici.");
  if (p === "/me") return { sub: "demo", username: "demo", admin: false, reads_all: true, cert: true, namespaces: [], maintains: [], pending: [], lookup_url: null, tenant: "Groupe Démo" };
  if (p === "/instances") return INSTANCES.map(({ sonar, ...i }) => i);
  if (p === "/checks") return CHECKS.map((c) => ({ ...c, scope: null }));
  if (p === "/activities") return { version: "5.0.2", items: ACTIVITIES };
  if (p === "/groups") {
    const g: Record<string, { instance: string; path: string; projects: number; measured: number; score_sum: number }> = {};
    for (const x of PROJECTS) {
      const e = (g[`${x.instance} ${x.namespace_path}`] ||= { instance: x.instance, path: x.namespace_path, projects: 0, measured: 0, score_sum: 0 });
      e.projects++; if (x.score != null && !x.last_error) { e.measured++; e.score_sum += x.score; }
    }
    return Object.values(g);
  }
  if (p === "/projects") {
    let items = inScope(q);
    if (q.get("q")) items = items.filter((x) => x.path.toLowerCase().includes(q.get("q")!.toLowerCase()));
    if (q.get("below_target")) items = items.filter((x) => x.score != null && x.score < 100);
    if (q.get("failed")) items = items.filter((x) => x.last_error);
    if (q.get("never")) items = items.filter((x) => x.score == null);
    if (q.get("foundation_missing")) items = items.filter((x) => x.statuses && !x.last_error && !foundation(x));
    if (q.get("trend")) items = items.filter((x) => !x.last_error && trendOf(x) === q.get("trend"));
    if (q.get("unmeasured")) items = items.filter((x) => x.score == null || x.last_error);
    if (q.get("vuln_coverage")) items = items.filter((x) => vulnCoverage(x) === q.get("vuln_coverage"));
    // As the API: the name shown (last segment), scores and dates highest first, "dir" reverses, no value last.
    const sort = q.get("sort") ?? "name";
    const sign = (q.get("dir") ?? (sort === "name" ? "asc" : "desc")) === "asc" ? 1 : -1;
    const key = (x: (typeof items)[number]) => (sort === "score" ? x.score : sort === "last_run" ? x.last_success_at : x.path.split("/").pop()!.toLowerCase());
    items = [...items].sort((a, b) => {
      const [ka, kb] = [key(a), key(b)];
      if (ka == null || kb == null) return ka == null ? (kb == null ? 0 : 1) : -1;
      return sign * (ka < kb ? -1 : ka > kb ? 1 : 0);
    });
    return { items: items.map((x) => ({ ...row(x), immediate: openOf(x).filter((o) => o.response === "immediate").length, overdue: openOf(x).filter((o) => o.late).length })), next_cursor: null };
  }
  if (p === "/projects/summary") {
    const items = inScope(q), analysed = items.filter((x) => x.score != null), sc = analysed.filter((x) => !x.last_error);
    const every = new URLSearchParams(q); every.delete("env");
    const all = inScope(every), count = (e: string) => all.filter((x) => x.topics.includes(e)).length;
    const dims = [...new Set(ACTIVITIES.map((a) => a.dimension))].sort();
    const gaps = ACTIVITIES.filter((a) => a.level <= TARGET).map((a) => {
      const measured = sc.filter((x) => ["implemented", "partial", "not_implemented"].includes(x.statuses![a.name].status));
      return { activity: a.name, level: a.level, dimension: a.dimension, missing: measured.filter((x) => x.statuses![a.name].status !== "implemented").length,
        partial: measured.filter((x) => x.statuses![a.name].status === "partial").length, measured: measured.length };
    }).filter((g) => g.missing).sort((a, b) => b.missing - a.missing || a.level - b.level);
    return {
      envs: { prod: count("prod"), test: count("test"), dev: count("dev"), none: all.filter((x) => !x.topics.length).length, total: all.length },
      total: items.length, analysed: analysed.length, measured: sc.length, score: avg(sc.map((x) => x.score!)), coverage: avg(sc.map((x) => x.coverage!)),
      below_target: sc.filter((x) => !x.last_error && x.score! < 100).length, failed: items.filter((x) => x.last_error).length, never: items.length - analysed.length,
      // As the API: the bands count measured projects only, a failed analysis is in unmeasured.
      high: sc.filter((x) => !x.last_error && x.score! >= 75).length, mid: sc.filter((x) => !x.last_error && x.score! >= 50 && x.score! < 75).length, low: sc.filter((x) => !x.last_error && x.score! < 50).length,
      dimensions: Object.fromEntries(dims.map((d) => [d, avg(sc.map((x) => x.by_dimension![d]).filter((v): v is number => v != null)) ?? 0])),
      gaps, lowest: [...sc].sort((a, b) => a.score! - b.score!).slice(0, 3).map(({ instance, path, score, coverage, last_success_at }) => ({ instance, path, score, coverage, last_success_at })),
      vulns: vulnSummary(items),
      feeds: { kev: { configured: true, fetched_at: iso(NOW), rows: 1484, published: null, error: null },
        epss: { configured: true, fetched_at: iso(NOW), rows: 299112, published: iso(NOW - DAY), error: null } },
      // Dated from the real clock: the 2-day freshness rule is read against today.
      sources: [{ name: "EPSS", completed_at: iso(Date.now()), error: null, via: "periskope" }, { name: "KEV", completed_at: iso(Date.now()), error: null, via: "periskope" },
        { name: "GITHUB", completed_at: iso(Date.now() - 3600_000), error: null, via: "dependency-track" }, { name: "NVD", completed_at: iso(Date.now() - 4 * DAY), error: null, via: "dependency-track" },
        { name: "OSV", completed_at: iso(Date.now() - 5 * 3600_000), error: null, via: "dependency-track" }],
      foundation_ok: items.filter((x) => foundation(x) && !x.last_error).length, foundation_missing: sc.filter((x) => !x.last_error && !foundation(x)).length, unmeasured: items.filter((x) => x.score == null || x.last_error).length,
      improving: sc.filter((x) => trendOf(x) === "up").length, declining: sc.filter((x) => trendOf(x) === "down").length,
      compared: sc.filter((x) => trendOf(x) != null).length,
      practices: sc.length ? { projects: sc.length, ...Object.fromEntries((["done", "partial", "missing", "unknown", "counted"] as const).map((k) => [k, avg(sc.map((x) => practices(x)![k]))])) } : null,
      vuln_coverage: Object.fromEntries(["reporting", "clean", "blind", "unmeasured"].map((b) => [b, items.filter((x) => vulnCoverage(x) === b).length])),
    };
  }
  if (p === "/vulnerabilities") {
    const measured = inScope(q).filter((x) => x.findings), needle = q.get("q")?.toLowerCase();
    const groups = new Map<string, { key: string; cve: boolean; title: string; severity: string; projects: number; detected_at: string; deadline_at: string | null; overdue: number; response: string }>();
    for (const { f, response: r, deadline_at: at, late } of measured.flatMap(openOf)) {
      if (needle && !f.key.toLowerCase().includes(needle) && !f.title.toLowerCase().includes(needle)) continue;
      const g = groups.get(f.key) ?? { key: f.key, cve: f.cve, title: f.title, severity: f.severity, projects: 0, detected_at: f.detected_at, deadline_at: null, overdue: 0, response: "deferred" };
      g.projects++;
      if (late) g.overdue++;
      if (at && (!g.deadline_at || at < g.deadline_at)) g.deadline_at = at;
      if (RESP.indexOf(r) < RESP.indexOf(g.response)) g.response = r;
      Object.assign(g, { kev: KEV.has(f.key), epss: epssOf(f.key), percentile: null });
      if (f.detected_at < g.detected_at) g.detected_at = f.detected_at;
      groups.set(f.key, g);
    }
    const rank = (s: string) => SEV.indexOf(s as (typeof SEV)[number]);
    for (const g of groups.values()) Object.assign(g, CERT.flags(g.key, measured.filter((x) => x.findings!.some((f) => f.key === g.key))));
    for (const [k, g] of groups) if ((q.get("late") && !g.overdue) || (q.get("kev") && !(g as { kev?: boolean }).kev) || (q.get("response") && g.response !== q.get("response"))) groups.delete(k);
    if (q.get("contested")) for (const [k, g] of groups) if (!(g as { contested?: boolean }).contested) groups.delete(k);
    return { measured: measured.length, sla_hours: SLA, items: [...groups.values()].filter((g) => !q.get("severity") || g.severity === q.get("severity")).sort((a, b) => RESP.indexOf(a.response) - RESP.indexOf(b.response) || rank(a.severity) - rank(b.severity) || b.projects - a.projects || a.key.localeCompare(b.key)) };
  }
  if (p === "/vulnerabilities/projects") {
    return inScope(q).flatMap((x) => openOf(x).filter((o) => o.f.key === q.get("key")).map(({ f, deadline_at, late }) => ({ instance: x.instance, path: x.path, score: x.score, coverage: x.coverage, severity: f.severity, type: DT_TYPES.has(f.type) && dtTrees(x) ? "dependency_track" : f.type, detected_at: f.detected_at, deadline_at, overdue: late,
      ...CERT.final(x, f), kev: KEV.has(f.key), epss: epssOf(f.key), ...(DT_TYPES.has(f.type) && dtTrees(x) ? { trees: dtTrees(x), components: [`${updateOf(f.key)?.component.split(":").at(-1)} ${updateOf(f.key)?.version}`] } : {}) })))
      .sort((a, b) => SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || a.instance.localeCompare(b.instance) || a.path.localeCompare(b.path));
  }
  if (p === "/vulnerabilities/by-project") {
    const needle = q.get("q")?.toLowerCase(), offset = Number(q.get("offset") ?? 0), limit = Number(q.get("limit") ?? 50);
    const rows = inScope(q).filter((x) => x.findings?.length && (!needle || x.path.toLowerCase().includes(needle))).map((x) => {
      const all = openOf(x), resp = Object.fromEntries(RESP.map((k) => [k, all.filter((o) => o.response === k).length]));
      return { instance: x.instance, path: x.path, score: x.score, coverage: x.coverage, total: all.length, overdue: all.filter((o) => o.late).length,
        kev: all.filter((o) => KEV.has(o.f.key)).length, by_response: resp };
    }).sort((a, b) => RESP.reduce((d, k) => d || b.by_response[k] - a.by_response[k], 0) || b.overdue - a.overdue || b.total - a.total || a.path.localeCompare(b.path));
    return { items: rows.slice(offset, offset + limit), next_offset: offset + limit < rows.length ? offset + limit : null };
  }
  if (p === "/projects/trend") {
    const sc = inScope(q).filter((x) => x.score != null && !x.last_error), now = avg(sc.map((x) => x.score!)) ?? 0;
    return {
      months: Array.from({ length: 11 }, (_, k) => ({ month: `2026-${String(k + 1).padStart(2, "0")}-01`, score: Math.max(3, now - (10 - k) * 2.1 + Math.sin(k * 1.7) * 2.5), projects: sc.length })),
      change: sc.length ? { since: "2026-10-01", delta: 2.1, projects: sc.length } : null,
      declining: sc.filter((x) => before(x) != null && x.score! < before(x)! - Number(q.get("drop") ?? 5)).sort((a, b) => a.score! - before(a)! - (b.score! - before(b)!)).slice(0, 10)
        .map((x) => ({ instance: x.instance, path: x.path, score: x.score, before: before(x), since: iso(NOW - 30 * DAY) })),
    };
  }
  if (p === "/groups/overview") {
    const inst = q.get("instance"), ns = q.get("namespace");
    const key = (x: Demo) => (!inst ? x.instance : !ns ? x.namespace_path.split("/")[0] : x.namespace_path === ns ? "" : x.namespace_path.slice(ns.length + 1).split("/")[0]);
    const rows: Record<string, Demo[]> = {};
    for (const x of inScope(q)) (rows[key(x)] ||= []).push(x);
    // The API's definitions: measured = a last analysis that succeeded; the score and foundation over the measured.
    return Object.entries(rows).map(([k, xs]) => {
      const measured = xs.filter((x) => x.score != null && !x.last_error);
      const found = xs.flatMap(openOf);
      return { key: k, total: xs.length, measured: measured.length, score: measured.length ? avg(measured.map((x) => x.score!)) : null,
        unmeasured: xs.length - measured.length, foundation_missing: measured.filter((x) => x.statuses && !foundation(x)).length, vulns_measured: xs.filter((x) => x.vulns).length,
        immediate: found.filter((o) => o.response === "immediate").length, overdue: found.filter((o) => o.late).length };
    });
  }
  if (p === "/groups/heatmap") {
    const inst = q.get("instance"), ns = q.get("namespace");
    const key = (x: Demo) => (!inst ? x.instance : !ns ? x.namespace_path.split("/")[0] : x.namespace_path === ns ? "" : x.namespace_path.slice(ns.length + 1).split("/")[0]);
    const dims = [...new Set(ACTIVITIES.map((a) => a.dimension))].sort();
    const rows: Record<string, Demo[]> = {};
    for (const x of inScope(q).filter((x) => x.score != null && !x.last_error)) (rows[key(x)] ||= []).push(x);
    return { dimensions: dims, rows: Object.entries(rows).map(([k, xs]) => ({ key: k, projects: xs.length,
      cells: Object.fromEntries(dims.map((d) => [d, avg(xs.map((x) => x.by_dimension![d]).filter((v): v is number => v != null))])) })) };
  }
  if (p === "/projects/export.csv") throw new DemoError(403, "Les exports sont désactivés dans la démo.");
  const runMatch = /^\/runs\/(\d+)(\/diff|\/evidence)?$/.exec(p);
  if (runMatch) {
    const id = Number(runMatch[1]);
    const proj = PROJECTS.find((x) => x.history.some((h) => h.id === id));
    const run = proj?.history.find((h) => h.id === id);
    if (!proj || !run) throw new DemoError(404, "Analyse introuvable.");
    if (runMatch[2] === "/evidence") return {};
    if (runMatch[2] === "/diff") {
      const prev = proj.history[proj.history.indexOf(run) - 1] ?? run;
      const pick = (h: typeof run) => ({ id: h.id, branch: h.branch, commit_sha: h.commit_sha, finished_at: h.finished_at, score: h.score, coverage: h.coverage });
      // A few of the project's evidences moved since the run before: enough to show what a change looks like.
      const moved = prev === run ? [] : Object.entries(proj.results ?? {}).filter(([, r]) => r.status === "pass" || r.status === "fail").slice(0, 3)
        .map(([check, r]) => ({ check, before: r.status === "pass" ? "fail" : "pass", after: r.status, before_message: "État différent à l'analyse précédente", after_message: r.message }));
      return { before: pick(prev), after: pick(run), comparable: true, gained: moved.filter((m) => m.after === "pass"), lost: moved.filter((m) => m.after === "fail"), changed: [] };
    }
    return { ...run, instance: proj.instance, path: proj.path, default_branch: "main", results: proj.results };
  }
  if (p.startsWith("/tracking")) return trackingRoute(p, q);
  const dt = dtRoute(p, q);
  if (dt !== undefined) return dt;
  const projMatch = /^\/projects\/([^/]+)\/(.+?)(\/branches|\/branch-scores|\/runs|\/roadmap)?$/.exec(p);
  if (projMatch) {
    const proj = PROJECTS.find((x) => x.instance === projMatch[1] && x.path === projMatch[2]);
    if (!proj) throw new DemoError(404, "Ce projet n'existe pas dans la démo.");
    if (projMatch[3] === "/branches") return ["main", "develop", "feat/securite", "fix/dependances"].map((name, i) => ({ name, default: i === 0, protected: i < 2, committed_at: iso(NOW - i * 2 * DAY) }));
    if (projMatch[3] === "/branch-scores") {
      const last = proj.history.at(-1);
      if (!last) return [];
      return [["main", 0], ["develop", 6], ["feat/securite", 14], ["release/2.3", -9]].map(([branch, delta], i) => {
        const score = Math.max(0, Math.min(100, (last.score ?? 0) + (delta as number)));
        // The reference branch is the project's last analysis itself: same run, same date as the header and the history.
        const at = i === 0 ? last.finished_at : iso(NOW - i * DAY);
        return { branch, comparable: i < 3, last_id: i === 0 ? last.id : last.id + i, last_status: "succeeded", last_at: at, run_id: last.id, score, coverage: last.coverage, finished_at: at, commit_sha: last.commit_sha };
      });
    }
    if (projMatch[3] === "/runs") return { items: [...proj.history].reverse(), next_cursor: null };
    if (projMatch[3] === "/roadmap") return roadmap(proj);
    const last = proj.history.at(-1);
    return { ...row(proj), statuses: proj.statuses, can_launch: false, active_run: null, dt: dtBricksOf(proj), closed: closedOf(proj),
      last_run: last && { id: last.id, commit_sha: last.commit_sha, finished_at: last.finished_at, results: proj.results, reused_from: null } };
  }
  // A few entries of what the journal records, so the demo's Journal reads like a real one.
  if (p === "/admin/audit") {
    const all = [
      { at: iso(NOW - 2 * 3600_000), actor: "cellule.cyber", action: "decision.create", target: "CVE-2023-26136", before: null, after: { response: "scheduled", reason: "Dépendance de test uniquement" } },
      { at: iso(NOW - 26 * 3600_000), actor: "lead.plateforme", action: "run.launch", target: `${PROJECTS[0].instance}:${PROJECTS[0].path}`, before: null, after: { branch: "main" } },
      { at: iso(NOW - 3 * DAY), actor: "admin", action: "scope.exclude", target: "organisation/check:sonar.false_positive", before: { decision: "retained" }, after: { decision: "excluded", reason: "SonarQube pas encore raccordé" } },
      { at: iso(NOW - 5 * DAY), actor: "cellule.cyber", action: "profile.create", target: "Exposé internet, données personnelles", before: null, after: { exposure: "internet" } },
      { at: iso(NOW - 9 * DAY), actor: "admin", action: "settings.update", target: "exception_days", before: { value: 60 }, after: { value: 90 } },
    ];
    const a = q.get("action");
    return { items: all.filter((x) => !a || x.action.startsWith(`${a}.`)), next_before: null, next_target: null };
  }
  if (p === "/scope") return CHECKS.map((c) => ({ target: "check", target_id: c.id, decision: "retained",
    reason: null, level: "défaut", inherited: false, author: null, updated_at: null }));
  throw new DemoError(404, "Indisponible dans la démo.");
}

export async function demoApi<T>(path: string, init: RequestInit = {}): Promise<T> {
  await new Promise((r) => setTimeout(r, 120)); // the feel of a network round trip
  try {
    return route(path, (init.method ?? "GET").toUpperCase(), typeof init.body === "string" ? JSON.parse(init.body) : {}) as T;
  } catch (e) {
    if (e instanceof DemoError) {
      const { ApiError } = await import("../api");
      throw new ApiError(e.status, e.message);
    }
    throw e;
  }
}
