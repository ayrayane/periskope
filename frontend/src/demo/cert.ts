// The cyber cell in the demo: environment profiles, decisions and the queue, kept in memory for the visit (a reload starts over).
// Scores follow FIRST's CVSS 3.1 formula, environmental metrics included; the server uses the `cvss` library for the same.

export interface DemoFinding { key: string; severity: string; title: string; detected_at: string }
export interface DemoProject { id: number; instance: string; path: string; namespace_path: string; topics: string[]; findings: DemoFinding[] | null }
interface Deps {
  projects: DemoProject[]; kev: Set<string>; epssOf: (key: string) => number | null; responseOf: (f: DemoFinding, topics: string[]) => string; now: number;
}
type Profile = { id: number; name: string; exposure: "internet" | "internal" | "isolated"; sso: boolean; data: "sensitive" | "internal" | "public";
  criticality: "high" | "medium" | "low"; is_default: boolean; reviewed_at: string; reviewed_by: string };
type Decision = Record<string, unknown> & { id: number; key: string; scope: string; instance: string | null; path: string | null; direction: string;
  response: string | null; status: string; expires_at: string; created_at: string; closed_at: string | null };

const DAY = 86_400_000;
const RESP = ["immediate", "out_of_cycle", "scheduled", "deferred"];
// What NVD and GitHub score each demo CVE (GitHub's reading of CVE-2024-28849 is far lower: a contested score).
const SOURCES: Record<string, Record<string, string>> = {
  "CVE-2021-44228": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", GITHUB: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" },
  "CVE-2021-45046": { NVD: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H" },
  "CVE-2021-45105": { NVD: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H" },
  "CVE-2021-44832": { NVD: "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H" },
  "CVE-2022-22965": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  "CVE-2016-1000027": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  "CVE-2024-22243": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N" },
  "CVE-2022-42889": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", GITHUB: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" },
  "CVE-2024-3094": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" },
  "CVE-2023-44487": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", GITHUB: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" },
  "CVE-2023-4863": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H" },
  "CVE-2024-21626": { NVD: "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H" },
  "CVE-2021-23337": { NVD: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H", GITHUB: "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H" },
  "CVE-2022-24999": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" },
  "CVE-2023-26136": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", GITHUB: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N" },
  "CVE-2024-28849": { NVD: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", GITHUB: "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N" },
  "CVE-2020-8908": { NVD: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N" },
};

// ---- CVSS 3.1 (FIRST), base and environmental

const W = { AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 }, CIA: { H: 0.56, L: 0.22, N: 0 } } as const;
const PR = (changed: boolean) => ({ N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 }) as Record<string, number>;
const REQ: Record<string, number> = { H: 1.5, M: 1, L: 0.5 };
const roundup = (x: number) => { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };
const parse = (v: string) => Object.fromEntries(v.split("/").slice(1).map((kv) => kv.split(":"))) as Record<string, string>;
const at = (t: Record<string, number>, k: string) => t[k];

function base(v: string) {
  const m = parse(v), changed = m.S === "C";
  const iss = 1 - (1 - at(W.CIA, m.C)) * (1 - at(W.CIA, m.I)) * (1 - at(W.CIA, m.A));
  const impact = changed ? 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 : 6.42 * iss;
  const expl = 8.22 * at(W.AV, m.AV) * at(W.AC, m.AC) * PR(changed)[m.PR] * at(W.UI, m.UI);
  return impact <= 0 ? 0 : roundup(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));
}

const REQUIREMENT = { sensitive: "H", internal: "M", public: "L", high: "H", medium: "M", low: "L" } as const;
function environmental(v: string, p: Profile) {
  const m = parse(v), changed = m.S === "C";
  const mav = p.exposure === "internal" && m.AV === "N" ? "A" : p.exposure === "isolated" && (m.AV === "N" || m.AV === "A") ? "L" : m.AV;
  const mpr = p.sso && m.PR === "N" ? "L" : m.PR;
  const cr = REQUIREMENT[p.data], ir = REQUIREMENT[p.criticality];
  const miss = Math.min(1 - (1 - REQ[cr] * at(W.CIA, m.C)) * (1 - REQ[ir] * at(W.CIA, m.I)) * (1 - REQ[ir] * at(W.CIA, m.A)), 0.915);
  const impact = changed ? 7.52 * (miss - 0.029) - 3.25 * (miss * 0.9731 - 0.02) ** 13 : 6.42 * miss;
  const expl = 8.22 * at(W.AV, mav) * at(W.AC, m.AC) * PR(changed)[mpr] * at(W.UI, m.UI);
  const score = impact <= 0 ? 0 : roundup(Math.min(changed ? 1.08 * (impact + expl) : impact + expl, 10));
  const vector = `${v}/CR:${cr}/IR:${ir}/AR:${ir}${mav !== m.AV ? `/MAV:${mav}` : ""}${mpr !== m.PR ? `/MPR:${mpr}` : ""}`;
  return { score, vector };
}
const severity = (x: number) => (x >= 9 ? "critical" : x >= 7 ? "high" : x >= 4 ? "medium" : x > 0 ? "low" : "info");

// ---- The demo's cyber cell

export function certDemo({ projects, kev, epssOf, responseOf, now }: Deps) {
  const iso = (t: number) => new Date(t).toISOString();
  const day = (t: number) => iso(t).slice(0, 10);
  const KEV_ADDED: Record<string, string> = { "CVE-2021-44228": "2021-12-10", "CVE-2021-45046": "2023-05-01", "CVE-2022-42889": "2023-01-12", "CVE-2024-3094": "2024-04-01", "CVE-2023-44487": day(now - 3 * DAY) };
  const CERTFR: Record<string, [string, string, string]> = { "CVE-2024-21626": ["CERTFR-2026-ALE-014", "Vulnérabilité dans runc", day(now - 5 * DAY)] };
  const profiles: Profile[] = [
    { id: 1, name: "Prudent", exposure: "internet", sso: false, data: "sensitive", criticality: "high", is_default: true, reviewed_at: iso(now - 60 * DAY), reviewed_by: "a.leroy" },
    { id: 2, name: "Exposé, données clients", exposure: "internet", sso: false, data: "sensitive", criticality: "medium", is_default: false, reviewed_at: iso(now - 230 * DAY), reviewed_by: "a.leroy" },
    { id: 3, name: "Portail public", exposure: "internet", sso: true, data: "internal", criticality: "medium", is_default: false, reviewed_at: iso(now - 420 * DAY), reviewed_by: "s.benali" },
    { id: 4, name: "Interne critique", exposure: "internal", sso: true, data: "sensitive", criticality: "high", is_default: false, reviewed_at: iso(now - 150 * DAY), reviewed_by: "a.leroy" },
    { id: 5, name: "Outillage interne", exposure: "internal", sso: true, data: "internal", criticality: "low", is_default: false, reviewed_at: iso(now - 17 * DAY), reviewed_by: "a.leroy" },
  ];
  const assignments = new Map<string, { kind: "group" | "project"; profile_id: number; updated_by: string; updated_at: string }>();
  for (const inst of new Set(projects.map((p) => p.instance))) {
    for (const [path, id] of [["plateforme", 5], ["applications/web", 3], ["applications/mobile", 2], ["data", 4], ["securite", 4]] as const) {
      assignments.set(`${inst}:${path}`, { kind: "group", profile_id: id, updated_by: "a.leroy", updated_at: iso(now - 40 * DAY) });
    }
  }
  const history = new Map<number, { at: string; actor: string; action: string; after: { reason?: string } | null }[]>([
    [2, [{ at: iso(now - 230 * DAY), actor: "a.leroy", action: "profile.update", after: { reason: "plan de reprise testé, coupure tolérée 4 h" } }]],
    [4, [{ at: iso(now - 150 * DAY), actor: "a.leroy", action: "profile.create", after: { reason: "traitements de nuit jamais publiés sur Internet" } }]],
  ]);
  const has = (key: string) => projects.some((x) => x.findings?.some((f) => f.key === key));
  const first = (key: string) => projects.find((x) => x.findings?.some((f) => f.key === key));
  let next = 1;
  const decisions: Decision[] = [];
  const seed = (key: string, d: Partial<Decision>) => { if (has(key)) decisions.push({ id: next++, key, scope: "org", instance: null, path: null, direction: "lower", response: "scheduled",
    justifications: ["config"], protection: null, comment: null, status: "active", snapshot: { kev: false, certfr: false, epss: 0.002, cvss: 6.5 }, expires_at: iso(now + 60 * DAY),
    proposed_by: null, decided_by: "a.leroy", created_at: iso(now - 30 * DAY), decided_at: iso(now - 30 * DAY), closed_at: null, closed_reason: null, ...d }); };
  const web = first("CVE-2021-23337");
  seed("CVE-2021-23337", { scope: "project", instance: web?.instance ?? null, path: web?.path ?? null, status: "proposed", justifications: ["path"], decided_by: null, decided_at: null,
    proposed_by: "equipe-portail", comment: "lodash n'est utilisé que pour cloneDeep, jamais template()", created_at: iso(now - 2 * DAY) });
  seed("CVE-2022-24999", { status: "lapsed", closed_at: iso(now - 4 * DAY), closed_reason: "EPSS passé de 0,8 % à 14 %", snapshot: { kev: false, certfr: false, epss: 0.008, cvss: 7.5 } });
  seed("CVE-2020-8908", { direction: "not_affected", response: null, justifications: ["runtime"], expires_at: iso(now + 6 * DAY), comment: "Guava n'est présent que dans les tests d'intégration" });
  seed("CVE-2023-26136", { justifications: ["input"], expires_at: iso(now + 75 * DAY), comment: "tough-cookie ne lit que des cookies de nos propres services" });
  const audit: string[] = [];

  const resolve = (instance: string, path: string, namespace: string) => {
    const own = assignments.get(`${instance}:${path}`);
    if (own) return own.profile_id;
    const parts = namespace.split("/");
    for (let n = parts.length; n > 0; n--) { const hit = assignments.get(`${instance}:${parts.slice(0, n).join("/")}`); if (hit) return hit.profile_id; }
    return 1;
  };
  const profileOf = (x: DemoProject, over?: Map<string, number | null>, overProfile?: Profile) => {
    let id: number;
    if (over) {
      const merged = new Map([...assignments].map(([k, v]) => [k, v.profile_id] as [string, number | null]));
      for (const [k, v] of over) merged.set(k, v);
      const look = (k: string) => merged.get(k) ?? undefined;
      const parts = x.namespace_path.split("/");
      id = look(`${x.instance}:${x.path}`) ?? (() => { for (let n = parts.length; n > 0; n--) { const h = look(`${x.instance}:${parts.slice(0, n).join("/")}`); if (h != null) return h; } return 1; })();
    } else id = resolve(x.instance, x.path, x.namespace_path);
    return overProfile && overProfile.id === id ? overProfile : profiles.find((p) => p.id === id)!;
  };
  const vectorOf = (key: string) => { const s = SOURCES[key]; return s ? Object.values(s).sort((a, b) => base(b) - base(a))[0] : null; };
  const contested = (key: string) => { const s = Object.values(SOURCES[key] ?? {}).map(base); return s.length > 1 && Math.max(...s) - Math.min(...s) >= 2; };
  const exploited = (key: string) => kev.has(key) || key in CERTFR;
  const exposedOf = (x: DemoProject) => x.topics.includes("prod") || !x.topics.some((t) => t === "test" || t === "dev");
  const active = (d: Decision) => d.status === "active" && Date.parse(d.expires_at) > Date.now();
  const applies = (d: Decision, x: DemoProject) => d.scope === "org" || (d.instance === x.instance && (d.scope === "instance"
    || (d.scope === "project" && d.path === x.path) || (d.scope === "group" && (x.namespace_path === d.path || x.namespace_path.startsWith(`${d.path}/`)))));
  const RANK = ["project", "group", "instance", "org"];
  const precise = (a: Decision, b: Decision) => RANK.indexOf(a.scope) - RANK.indexOf(b.scope) || (b.path ?? "").length - (a.path ?? "").length
    || String(b.decided_at ?? "").localeCompare(String(a.decided_at ?? ""));
  // Retaining a source changes the base vector, never the response: it is not the decision on the response.
  const decisionFor = (key: string, x: DemoProject) => decisions.filter((d) => d.key === key && active(d) && d.direction !== "source" && applies(d, x)).sort(precise)[0];
  const sourceFor = (key: string, x: DemoProject) => decisions.filter((d) => d.key === key && active(d) && d.direction === "source" && applies(d, x)).sort(precise)[0];
  /** Covered: a decision in force or a proposal applies to this project. */
  const covered = (key: string, x: DemoProject) => decisions.some((d) => d.key === key && (active(d) || d.status === "proposed") && applies(d, x));
  /** The SQL's respond(): the cyber cell's decision, and the floor for an exploited finding in production. */
  const final = (x: DemoProject, f: DemoFinding, base = responseOf(f, x.topics)) => {
    // A CERT-FR alert counts as exploited, like KEV.
    const policy = f.key in CERTFR ? (exposedOf(x) ? "immediate" : "out_of_cycle") : base;
    const d = decisionFor(f.key, x);
    if (!d) return { response: policy, decision: null };
    if (d.direction === "not_affected") return { response: "deferred", decision: d.id };
    let r = RESP.indexOf(policy);
    const t = d.response ? RESP.indexOf(d.response) : r;
    if (d.direction === "lower") r = Math.max(r, t);
    if (d.direction === "raise") r = Math.min(r, t);
    if (exploited(f.key) && exposedOf(x)) r = Math.min(r, 1);
    return { response: RESP[r], decision: d.id };
  };
  const facts = (key: string) => ({ kev: kev.has(key), certfr: key in CERTFR, epss: epssOf(key), cvss: vectorOf(key) ? base(vectorOf(key)!) : null });
  const touched = (key: string) => projects.flatMap((x) => (x.findings ?? []).filter((f) => f.key === key).map((f) => ({ x, f })));

  const context = (key: string) => {
    const rows = touched(key).map(({ x, f }) => {
      const kept = sourceFor(key, x), vector = kept ? SOURCES[key]?.[String(kept.source)] ?? vectorOf(key) : vectorOf(key);
      const p = profileOf(x), env = vector ? environmental(vector, p) : null, { response, decision } = final(x, f);
      const policy = f.key in CERTFR ? (exposedOf(x) ? "immediate" : "out_of_cycle") : responseOf(f, x.topics);
      const sla = { immediate: 7, out_of_cycle: 30, scheduled: 90 }[response];
      return { instance: x.instance, path: x.path, severity: f.severity, env_severity: env ? severity(env.score) : f.severity, base_score: vector ? base(vector) : null,
        env_score: env?.score ?? null, env_vector: env?.vector ?? null, profile: p.name, policy, response, decision, dev_only: false, exposed: exposedOf(x),
        deadline_at: sla ? iso(Date.parse(f.detected_at) + sla * DAY) : null };
    }).sort((a, b) => RESP.indexOf(a.response) - RESP.indexOf(b.response) || a.path.localeCompare(b.path));
    const e = epssOf(key);
    return {
      key, facts: { kev_read: true, certfr_read: true, kev: kev.has(key), kev_added: KEV_ADDED[key] ?? null, ransomware: key === "CVE-2021-44228", certfr: CERTFR[key]?.[0] ?? null, certfr_title: CERTFR[key]?.[1] ?? null,
        certfr_published: CERTFR[key]?.[2] ?? null, epss: e, percentile: null, epss_peak: e, above_since: null, threshold: 0.1 },
      sources: Object.entries(SOURCES[key] ?? {}).map(([source, v]) => ({ source, vector: v, score: base(v) })).sort((a, b) => b.score - a.score),
      contested: contested(key), projects: rows, decisions: decisions.filter((d) => d.key === key).sort((a, b) => b.created_at.localeCompare(a.created_at)),
      can_decide: true, can_propose: [], sla_hours: { immediate: 168, out_of_cycle: 720, scheduled: 2160 }, me: "demo",
    };
  };

  const keys = () => [...new Set(projects.flatMap((x) => (x.findings ?? []).map((f) => f.key)))];
  const queueKey = (key: string) => {
    const rows = touched(key);
    return { key, title: rows[0]?.f.title ?? null, projects: rows.length, prod: rows.filter(({ x }) => exposedOf(x)).length,
      response: RESP[Math.min(...rows.map(({ x, f }) => RESP.indexOf(final(x, f).response)))], kev_added: KEV_ADDED[key] ?? null, certfr: CERTFR[key]?.[0] ?? null,
      certfr_published: CERTFR[key]?.[2] ?? null, contested: contested(key), sources: Object.fromEntries(Object.entries(SOURCES[key] ?? {}).map(([s, v]) => [s, { vector: v, score: base(v) }])) };
  };
  const queue = () => {
    const recent = (d: string | undefined) => !!d && Date.parse(d) >= now - 15 * DAY;
    // A CVE stays in the queue while one of its projects has no decision.
    const open = (key: string) => touched(key).every(({ x }) => covered(key, x));
    const out = {
      threats: keys().filter((k) => exploited(k) && (recent(KEV_ADDED[k]) || recent(CERTFR[k]?.[2])) && !open(k)).map(queueKey),
      proposals: decisions.filter((d) => d.status === "proposed"),
      lapsed: decisions.filter((d) => (d.status === "lapsed" || d.status === "expired") && !decisions.some((x) => x.key === d.key && x.scope === d.scope && x.path === d.path
        && x.instance === d.instance && (active(x) || x.status === "proposed") && x.created_at > (d.closed_at ?? ""))),
      expiring: decisions.filter((d) => active(d) && Date.parse(d.expires_at) < Date.now() + 15 * DAY),
      contested: keys().filter((k) => contested(k) && !open(k)).map(queueKey),
    };
    const counts = Object.fromEntries(Object.entries(out).map(([k, v]) => [k, v.length]));
    return { ...out, counts, total: new Set(Object.values(out).flatMap((v) => v.map((x) => x.key))).size };
  };

  const profilesView = () => {
    const usage = new Map<number, number>();
    for (const x of projects) { const id = resolve(x.instance, x.path, x.namespace_path); usage.set(id, (usage.get(id) ?? 0) + 1); }
    const groups = [...new Set(projects.flatMap((x) => x.namespace_path.split("/").map((_, i, a) => `${x.instance}:${a.slice(0, i + 1).join("/")}`)))].sort()
      .map((k) => ({ instance: k.slice(0, k.indexOf(":")), path: k.slice(k.indexOf(":") + 1) }));
    return {
      profiles: profiles.map((p) => ({ ...p, stale: Date.parse(p.reviewed_at) < now - 365 * DAY, projects: usage.get(p.id) ?? 0,
        groups: [...assignments.values()].filter((a) => a.kind === "group" && a.profile_id === p.id).length })).sort((a, b) => Number(b.is_default) - Number(a.is_default) || a.name.localeCompare(b.name)),
      assignments: [...assignments].map(([k, a]) => ({ instance: k.slice(0, k.indexOf(":")), path: k.slice(k.indexOf(":") + 1), ...a })),
      groups, default: 1,
    };
  };
  const simulate = (over?: Map<string, number | null>, overProfile?: Profile) => {
    let lower = 0, higher = 0;
    const hit = new Set<number>();
    for (const x of projects) for (const f of x.findings ?? []) {
      const v = vectorOf(f.key);
      if (!v) continue;
      const before = severity(environmental(v, profileOf(x)).score), after = severity(environmental(v, profileOf(x, over ?? new Map(), overProfile)).score);
      if (before === after) continue;
      hit.add(x.id);
      const S = ["critical", "high", "medium", "low", "info"];
      if (S.indexOf(after) > S.indexOf(before)) lower++; else higher++;
    }
    return { lower, higher, projects: hit.size };
  };

  /** Answers the CERT's routes, or undefined for any other. */
  function route(p: string, method: string, body: Record<string, unknown>): unknown {
    let m: RegExpExecArray | null;
    if (p === "/cert/summary") {
      const counts: Record<string, number> = {};
      for (const d of decisions.filter(active)) counts[d.direction] = (counts[d.direction] ?? 0) + 1;
      return { active: counts, queue: queue().total };
    }
    if (p === "/cert/queue") return queue();
    if ((m = /^\/cves\/(.+)\/context$/.exec(p))) return context(m[1]);
    if (p === "/profiles" && method === "GET") return profilesView();
    if (p === "/profiles" && method === "POST") {
      const id = Math.max(...profiles.map((x) => x.id)) + 1;
      const created = { id, ...(body as Omit<Profile, "id">), is_default: false, reviewed_at: iso(Date.now()), reviewed_by: "demo" } as Profile;
      profiles.push(created);
      history.set(id, [{ at: iso(Date.now()), actor: "demo", action: "profile.create", after: { reason: String(body.reason ?? "") } }]);
      return created;
    }
    if ((m = /^\/profiles\/(\d+)\/history$/.exec(p))) return history.get(Number(m[1])) ?? [];
    if ((m = /^\/profiles\/(\d+)$/.exec(p))) {
      const i = profiles.findIndex((x) => x.id === Number(m![1]));
      if (i < 0) throw Object.assign(new Error("Profil introuvable."), { status: 404 });
      if (method === "DELETE") {
        if (profiles[i].is_default) throw Object.assign(new Error("Le profil par défaut ne se supprime pas."), { status: 409 });
        for (const [k, a] of assignments) if (a.profile_id === profiles[i].id) assignments.delete(k);
        profiles.splice(i, 1);
        return undefined;
      }
      const { reason, ...values } = body;
      profiles[i] = { ...profiles[i], ...(values as Partial<Profile>), reviewed_at: iso(Date.now()), reviewed_by: "demo" };
      history.set(profiles[i].id, [{ at: iso(Date.now()), actor: "demo", action: "profile.update", after: { reason: String(reason ?? "") } }, ...(history.get(profiles[i].id) ?? [])]);
      return profiles[i];
    }
    if (p === "/profiles/preview") {
      const a = body.assignment as { instance: string; path: string; profile_id: number | null } | undefined;
      const values = body.values as Profile | undefined;
      return simulate(a ? new Map([[`${a.instance}:${a.path}`, a.profile_id]]) : undefined, values && body.id ? { ...values, id: Number(body.id) } : undefined);
    }
    if (p === "/profile-assignments") {
      const a = body as { instance: string; path: string; kind: "group" | "project"; profile_id: number | null };
      if (a.profile_id == null) assignments.delete(`${a.instance}:${a.path}`);
      else assignments.set(`${a.instance}:${a.path}`, { kind: a.kind, profile_id: a.profile_id, updated_by: "demo", updated_at: iso(Date.now()) });
      audit.push(`profile.assign ${a.instance}:${a.path}`);
      return a;
    }
    if ((m = /^\/cves\/(.+)\/decisions$/.exec(p))) {
      const d = { id: next++, key: m[1], instance: null, path: null, protection: null, comment: null, ...(body as object), status: "active",
        snapshot: facts(m[1]), expires_at: iso(Date.now() + Number(body.days ?? 90) * DAY), proposed_by: null, decided_by: "demo",
        created_at: iso(Date.now()), decided_at: iso(Date.now()), closed_at: null, closed_reason: null, source: null } as unknown as Decision;
      // One decision in force per CVE and scope: the new one replaces the old.
      for (const x of decisions) if (x.key === d.key && x.scope === d.scope && x.path === d.path && x.instance === d.instance && x.status === "active"
        && (x.direction === "source") === (d.direction === "source")) Object.assign(x, { status: "revoked", closed_at: d.created_at, closed_reason: `remplacée par la décision n° ${d.id}` });
      decisions.push(d);
      return d;
    }
    if ((m = /^\/decisions\/(\d+)(?:\/(accept|refuse|extend))?$/.exec(p))) {
      const d = decisions.find((x) => x.id === Number(m![1]));
      if (!d) throw Object.assign(new Error("Décision introuvable."), { status: 404 });
      const t = iso(Date.now());
      if (method === "DELETE") Object.assign(d, { status: "revoked", closed_at: t, closed_reason: "retirée par demo" });
      else if (m[2] === "accept") Object.assign(d, { status: "active", decided_by: "demo", decided_at: t, snapshot: facts(d.key) });
      else if (m[2] === "refuse") Object.assign(d, { status: "refused", decided_by: "demo", decided_at: t, closed_at: t, closed_reason: String(body?.reason ?? "") || "refusée par la cellule cyber" });
      else if (m[2] === "extend") d.expires_at = iso(Math.max(Date.parse(d.expires_at), Date.now()) + 90 * DAY);
      return method === "DELETE" ? undefined : d;
    }
    return undefined;
  }

  return { route, final, flags: (key: string, rows: DemoProject[]) => ({ certfr: key in CERTFR, contested: contested(key),
    decided: rows.some((x) => !!decisionFor(key, x)) }) };
}
