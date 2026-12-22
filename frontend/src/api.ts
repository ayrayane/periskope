// Client of the Periskope API: same origin, Bearer token from Keycloak, RFC 7807 errors turned into messages.
import { SIGNED_OUT, userManager } from "./auth";

export class ApiError extends Error {
  constructor(public status: number, message: string, public body?: unknown) {
    super(message);
  }
}

// Has the API accepted this session's token once? A refusal later is a session that ended, not a sign-in set up wrong.
let accepted = false;

export const DEMO = import.meta.env.VITE_DEMO === "1";

/** A link from an answer (GitLab's web_url, a fix's docs): http(s) only, never a javascript: URL. */
export const safeHref = (u: string) => (/^https?:\/\//i.test(u) ? u : undefined);

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  // Demo build: a fictitious estate answered in the browser, no server and no sign-in.
  if (DEMO) return (await import("./demo/api")).demoApi<T>(path, init);
  // init.signal lets TanStack Query abort a request whose answer nobody waits for any more.
  const user = await (await userManager()).getUser();
  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers: { "Content-Type": "application/json", ...(user ? { Authorization: `Bearer ${user.access_token}` } : {}), ...init.headers },
  }).catch((e: unknown) => {
    // A cut network reads « Failed to fetch »: say it in the reader's words. An abort stays an abort.
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError(0, "Serveur Periskope injoignable : vérifiez la connexion, puis réessayez.");
  });
  if (!res.ok) {
    const body = await res.json().catch(() => null);
    // Refused token: the sign-in page takes over with the API's reason, never an automatic redirect that could loop on Keycloak.
    if (res.status === 401) {
      await (await userManager()).removeUser();
      window.dispatchEvent(new CustomEvent(SIGNED_OUT, { detail: { why: body?.detail, accepted } }));
    }
    throw new ApiError(res.status, body?.detail ?? (res.status >= 500 ? `Periskope n'a pas pu répondre (erreur ${res.status}).` : res.status === 403 ? "Action refusée : vos droits ne la permettent pas." : `Erreur ${res.status}`), body);
  }
  accepted = true;
  return res.status === 204 ? (undefined as T) : res.json();
}

/** Saves an API file (CSV) through the authenticated fetch: a plain link would not carry the token. */
export async function download(path: string): Promise<void> {
  if (DEMO) throw new ApiError(403, "Les exports sont désactivés dans la démo.");
  const user = await (await userManager()).getUser();
  const res = await fetch(`/api/v1${path}`, { headers: user ? { Authorization: `Bearer ${user.access_token}` } : {} }).catch(() => {
    throw new ApiError(0, "Serveur Periskope injoignable : vérifiez la connexion, puis réessayez.");
  });
  if (!res.ok) throw new ApiError(res.status, `Erreur ${res.status}`);
  const name = /filename="([^"]+)"/.exec(res.headers.get("content-disposition") ?? "")?.[1] ?? "periskope.csv";
  const url = URL.createObjectURL(await res.blob());
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export interface Trend {
  months: { month: string; score: number; projects: number }[];
  // The last month's move, on the projects measured both months only.
  change: { since: string; delta: number; projects: number } | null;
  // Both scores computed on the same check catalogue.
  declining: { instance: string; path: string; score: number; before: number; since: string }[];
}
export interface Heatmap { dimensions: string[]; rows: { key: string; projects: number; cells: Record<string, number> }[] }

// GitLab paths keep their slashes: each segment is encoded on its own.
export const projectUrl = (instance: string, path: string) => `/projects/${encodeURIComponent(instance)}/${path.split("/").map(encodeURIComponent).join("/")}`;

export type CheckStatus = "pass" | "fail" | "unknown" | "not_applicable";
export type ActivityStatus = "implemented" | "partial" | "not_implemented" | "unknown" | "not_applicable" | "out_of_scope";

export interface Instance { slug: string; name: string; url: string; enterprise: boolean; last_sync_at: string | null }
/** measured: projects whose last analysis succeeded; score_sum adds up their scores only. */
export interface Group { instance: string; path: string; projects: number; measured: number; score_sum: number }

export interface Vulns { critical: number; high: number; medium: number; low: number; info: number; unknown: number }

/** SSVC response (D14): it sets the correction deadline (Immédiat, Hors cycle, Planifié; Différé has none). */
export type Response = "immediate" | "out_of_cycle" | "scheduled" | "deferred";
export interface VulnItem { key: string; cve: boolean; title: string; severity: keyof Vulns; projects: number; detected_at: string | null; deadline_at: string | null; overdue: number; response: Response; kev: boolean; epss: number | null; percentile: number | null;
  // A CERT-FR alert, sources that disagree on the CVSS score, a CERT decision in force. Older APIs do not send them.
  certfr?: boolean; contested?: boolean; decided?: boolean }
// envs, trees, components: where Dependency-Track finds it (type dependency_track).
export interface VulnProject { instance: string; path: string; score: number | null; coverage: number | null; severity: keyof Vulns; type: string; detected_at: string | null; deadline_at: string | null; overdue: boolean; response: Response; kev: boolean; epss: number | null; envs?: string[] | null; trees?: string[] | null; components?: string[] | null }
/** A project's open vulnerabilities, counted by SSVC response, past their deadline and exploited (KEV). */
export interface VulnByProject { instance: string; path: string; score: number | null; coverage: number | null; total: number; overdue: number; kev: number; by_response: Record<Response, number> }
/** Correction deadlines in hours by SSVC response (Différé has none). */
export type Sla = Partial<Record<Response, number>>;
/** One analysed branch of a project: its latest run and its latest successful score. */
export interface BranchScore { comparable: boolean; branch: string; last_id: number; last_status: Run["status"]; last_at: string; run_id: number | null; score: number | null; coverage: number | null; finished_at: string | null; commit_sha: string | null }

/** The practices behind a score, up to the target level: done, partial, missing (absent), not verified, and how many are expected. */
export interface Practices { done: number; partial: number; missing: number; unknown: number; counted: number }
/** Whether a project's vulnerability count can be trusted: it reports some, it publishes an SBOM and has none, it has no SBOM (zero means nothing), or it is not measured. */
export type VulnCoverage = "reporting" | "clean" | "blind" | "unmeasured";

export interface Summary { total: number; analysed: number; measured: number; foundation_missing: number; score: number | null; coverage: number | null; below_target: number; failed: number; never: number; high: number; mid: number; low: number; dimensions: Record<string, number>;
  gaps: { activity: string; level: number; dimension: string; missing: number; partial: number; measured: number }[];
  lowest: { instance: string; path: string; score: number; coverage: number; last_success_at: string | null }[];
  // Projects with every level-1 practice in place; compared with their score 30 days ago (compared: those with such a history); never analysed or last analysis failed.
  foundation_ok: number; improving: number; declining: number; compared: number; unmeasured: number;
  // Averages per analysed project; null before any analysis.
  practices: (Practices & { projects: number }) | null;
  vuln_coverage: Record<VulnCoverage, number>;
  // null: no project of the scope measured (GitLab without Ultimate).
  vulns: (Vulns & { total: number; projects: number; exposed: { instance: string; path: string; vulns: Vulns }[]; sla_hours: Sla; overdue: Sla;
    by_response: Record<Response, number>; dated: number; kev: number }) | null;
  feeds: Record<"kev" | "epss", Feed> & { certfr?: Feed };
  // Every CVE source and its last completed update: KEV and EPSS (Periskope), NVD, GitHub, OSV (Dependency-Track).
  sources: Source[];
  // Projects of the scope per environment, whatever ?env= asks: a project is counted under each topic it carries.
  envs: Record<Env | "total", number> }
export interface Source { name: string; completed_at: string | null; error: string | null; via: "periskope" | "dependency-track" }
/** A Dependency-Track brick of a project: the version running in a tree (environment or delivered version). */
export interface DtBrick { tree: string; env: string | null; uuid: string; version: string | null; sbom: boolean; by_tag: boolean; components: number | null; no_purl: number | null }
export interface DtTree { uuid: string; name: string; env: string | null; active: boolean; synced_at: string; bricks: number; no_sbom: number; open: number; immediate: number }
export interface DtTreeBrick { uuid: string; name: string; version: string | null; active: boolean; sbom: boolean; by_tag: boolean; components: number | null; no_purl: number | null; instance: string | null; path: string | null }
export interface DtFinding { key: string; cve: boolean; title: string | null; severity: keyof Vulns; response: Response; kev: boolean; epss: number | null; where: string[] }
export interface DtVersion { tree: Omit<DtTree, "bricks" | "no_sbom" | "open" | "immediate">; bricks: DtTreeBrick[]; findings: DtFinding[] }
export interface DtCompare { a: DtVersion["tree"]; b: DtVersion["tree"]; bricks: { name: string; a: string | null; b: string | null }[]; only_a: DtFinding[]; only_b: DtFinding[]; both: DtFinding[] }
/** Where a CVE stands, version by version, for its follow-up sheet. Status: open, not concerned (VEX), exception, resolved. */
export interface DtPlace { tree_uuid: string; tree: string; env: string | null; tree_active: boolean; brick: string; version: string | null; active: boolean; instance: string | null; path: string | null;
  component_name: string | null; component_version: string | null; title: string | null; severity: keyof Vulns; vector: string | null; kev: boolean; epss: number | null;
  state: string | null; analysis_response: string | null; justification: string | null; detail: string | null; analysed_at: string | null; expires_on: string | null; attributed_at: string | null;
  status: "open" | "not_concerned" | "exception" | "resolved"; response: Response;
  // The version of the component that fixes it (GitHub advisory in DT), and whether reaching it crosses a major version.
  fix?: "fixed" | "no_fix" | "unknown"; fixed_in?: string | null; major?: boolean }
/** The NVD record from Dependency-Track's own mirror: readable without Internet. */
export interface NvdRecord { description: string | null; published: string | null; updated: string | null; cwes: { id: string; name: string | null }[]; references: string[] }
/** One child of the scope (a workspace, a group, a subgroup) with its headline figures: the overview the dashboard opens on. */
export interface OverviewRow { key: string; total: number; measured: number; score: number | null; unmeasured: number; foundation_missing: number;
  // Projects whose vulnerabilities are known: at 0, no urgent CVE proves nothing.
  vulns_measured: number; immediate: number; overdue: number }
export interface CveSheet { key: string; nvd?: NvdRecord | null; places: DtPlace[]; fixed_in: { tree: string; env: string | null; tree_active: boolean; brick: string; version: string | null; active: boolean }[];
  ledger: { instance: string; path: string; opened_at: string; closed_at: string | null; response: Response | null; deadline_at: string | null }[];
  // GitLab issues opened from Periskope to fix it, and the instances where one can be opened with one's own GitLab account.
  issues?: { instance: string; path: string; iid: number; url: string }[]; issue_instances?: string[] }
export interface DtException { key: string; title: string | null; severity: keyof Vulns; kind: "exception" | "not_concerned"; state: string | null; justification: string | null; response: string | null;
  detail: string | null; analysed_at: string | null; expires_on: string | null; expired: boolean | null; brick: string; version: string | null; tree: string; instance: string | null; path: string | null }
/** One update with its gain: a component version carrying open CVEs in what runs, the version that fixes them, the latest release DT knows. */
export interface DtQuickWin { component: string; version: string | null; latest: string | null; cves: number; exploited: number; critical: number; high: number;
  // The first version that fixes every CVE whose fix is known (GitHub advisories in Dependency-Track), how many it fixes, and how many have no fix yet.
  target: string | null; fixed: number; no_fix: number; major?: boolean;
  keys: { key: string; severity: keyof Vulns; exploited: boolean; fix: "fixed" | "no_fix" | "unknown"; fixed_in: string | null }[]; projects: { instance: string | null; path: string | null; brick: string }[] }
type DtBrickRef = { uuid: string; name: string; version: string | null; components: number | null; no_purl: number | null; tree: string; instance: string | null; path: string | null };
/** What Dependency-Track says needs doing in the scope (null fields when DT is not configured). */
export interface DtWork { configured: boolean; synced_at?: string | null; no_sbom?: DtBrickRef[]; by_tag?: DtBrickRef[]; no_purl?: DtBrickRef[]; expired_exceptions?: number; stale_sources?: { name: string; completed_at: string | null; via: string }[] }
/** The five indicators for management (D11), month by month from the ledger, and today's SBOM coverage and exceptions. */
export interface Indicators { months: { month: string; immediate_fixed: number; immediate_on_time: number; days: Partial<Record<Response, number | null>>; overdue_stock: number }[];
  sbom: { bricks: number; with_sbom: number } | null; exceptions: { active: number; expired: number } | null }
/** An exploitation feed read from the internal mirror: configured or not, last good read, last error. */
export interface Feed { configured: boolean; fetched_at?: string | null; rows?: number | null; published?: string | null; error?: string | null }

/** A project's environment is the GitLab topic prod, test or dev it carries; none: it carries none of them. */
export type Env = "prod" | "test" | "dev" | "none";

export interface ProjectRow {
  id: number;
  instance: string;
  path: string;
  namespace_path: string;
  default_branch: string | null;
  target_level: number;
  score: number | null;
  coverage: number | null;
  by_dimension: Record<string, number | null> | null;
  last_success_at: string | null;
  last_error: string | null;
  last_run_id: number | null;
  last_status: string | null;
  vulns: Vulns | null;
  immediate: number;
  overdue: number;
  practices: Practices | null;
  vuln_coverage: VulnCoverage;
  // GitLab topics, lower-cased.
  topics: string[];
}

export interface CheckResult {
  status: CheckStatus;
  message: string;
  action?: string;
  reused?: boolean;
}

export interface Project extends ProjectRow {
  // Dependency-Track bricks of the project, one per tree where it runs; null without DT.
  dt?: DtBrick[] | null;
  can_launch: boolean;
  active_run: number | null;
  statuses: Record<string, { status: ActivityStatus; to_confirm: boolean }> | null;
  last_run?: { id: number; commit_sha: string; finished_at: string; results: Record<string, CheckResult>; reused_from: number | null };
}

export interface Run {
  id: number;
  branch: string;
  commit_sha: string | null;
  trigger: string;
  requested_by: string | null;
  status: "queued" | "running" | "succeeded" | "failed" | "cancelled";
  created_at: string;
  finished_at: string | null;
  error: string | null;
  score: number | null;
  coverage: number | null;
}

export interface Check {
  id: string;
  title: string;
  source: string;
  activity: string;
  level: number;
  kind: "proof" | "hint";
  scope: { decision: "retained" | "excluded"; reason: string } | null;
  fix: Fix | null;
}

export interface Fix {
  steps: string[];
  snippet?: { file: string; lang: string; code: string };
  docs: { title: string; url: string }[];
  tier?: string;
}

export interface Activity {
  uuid: string;
  name: string;
  dimension: string;
  subdimension: string;
  level: number;
  usefulness: number;
}

export interface Branch {
  name: string;
  default: boolean;
  protected: boolean;
  committed_at: string;
}

export interface RunDetail extends Run {
  instance: string;
  path: string;
  default_branch: string;
  results: Record<string, CheckResult> | null;
}

interface DiffRow {
  check: string;
  before: CheckStatus;
  after: CheckStatus;
  before_message: string;
  after_message: string;
}

export interface Diff {
  before: Pick<Run, "id" | "branch" | "commit_sha" | "finished_at" | "score" | "coverage">;
  after: Pick<Run, "id" | "branch" | "commit_sha" | "finished_at" | "score" | "coverage">;
  comparable: boolean;
  gained: DiffRow[];
  lost: DiffRow[];
  changed: DiffRow[];
}

export interface RoadmapItem {
  activity: string;
  dimension: string;
  level: number;
  status: ActivityStatus;
  blocked_by: string[];
  steps: { check: string; action: string | null; message: string }[];
}

export interface ScopeRow {
  target: "check" | "activity";
  target_id: string;
  decision: "retained" | "excluded";
  reason: string | null;
  level: "organisation" | "instance" | "projet" | "défaut";
  inherited: boolean;
  author: string | null;
  updated_at: string | null;
}

export interface Me {
  sub: string;
  username: string;
  admin: boolean;
  reads_all: boolean;
  // The cyber cell (Keycloak role `cert`): decides on CVEs in context and keeps the environment profiles.
  cert?: boolean;
  // Instances whose GitLab rights are still being read. An API older than this page does not send it.
  pending?: string[];
  // Instances whose workspace this person manages (Keycloak group <slug>.manager): every project there is visible.
  manages?: string[];
  // The organisation's Vulnerability-Lookup, where each CVE links; null: the NVD.
  lookup_url?: string | null;
  // False without Internet: no link to nvd.nist.gov.
  nvd_link?: boolean;
  /** The tenant's name: every workspace is in it. */
  tenant?: string | null;
}
/** The tenant, every workspace: its name when the chart gives one. */
export const tenantLabel = (me?: Me) => me?.tenant || "Tous les workspaces";
/** Who is signed in, asked the same way everywhere so that the pages share one answer. */
export const meQuery = { queryKey: ["me"], queryFn: () => api<Me>("/me"), staleTime: 60_000 };

// The cyber cell: a CVE in our context, its decisions, the environment profiles and the queue of what the policy cannot settle alone.
export type Direction = "lower" | "raise" | "not_affected" | "confirm" | "source";
export type DecisionScope = "org" | "instance" | "group" | "project";
export interface Decision {
  id: number; key: string; scope: DecisionScope; instance: string | null; path: string | null; direction: Direction; response: Response | null;
  // With « source »: the database whose CVSS vector the cyber cell retained.
  source: string | null;
  justifications: string[]; protection: string | null; comment: string | null;
  status: "proposed" | "active" | "refused" | "lapsed" | "expired" | "revoked";
  snapshot: { kev: boolean; certfr: boolean; epss: number | null; cvss: number | null }; expires_at: string;
  proposed_by: string | null; decided_by: string | null; created_at: string; decided_at: string | null; closed_at: string | null; closed_reason: string | null;
}
export interface CveProject {
  instance: string; path: string; severity: keyof Vulns; env_severity: keyof Vulns; base_score: number | null; env_score: number | null; env_vector: string | null;
  profile: string | null; policy: Response; response: Response; decision: number | null; dev_only: boolean; exposed: boolean; deadline_at: string | null;
}
export interface CveContext {
  key: string;
  // kev_read, certfr_read: is that feed configured at all? Without it, « no alert » means nothing.
  facts: { kev: boolean; kev_read?: boolean; certfr_read?: boolean; kev_added: string | null; ransomware: boolean | null; certfr: string | null; certfr_title: string | null; certfr_published: string | null;
    epss: number | null; percentile: number | null; epss_peak: number | null; above_since: string | null; threshold: number };
  sources: { source: string; vector: string; score: number }[];
  contested: boolean; projects: CveProject[]; decisions: Decision[]; can_decide: boolean; can_propose: string[]; sla_hours: Sla;
  // The viewer's login: their own proposals are the ones they may withdraw.
  me: string;
}
export type Exposure = "internet" | "internal" | "isolated";
export type DataKind = "sensitive" | "internal" | "public";
export type Criticality = "high" | "medium" | "low";
export interface EnvProfile {
  id: number; name: string; exposure: Exposure; sso: boolean; data: DataKind; criticality: Criticality; is_default: boolean;
  reviewed_at: string; reviewed_by: string | null; stale: boolean; projects: number; groups: number;
}
export interface EnvAssignment { instance: string; path: string; kind: "group" | "project"; profile_id: number; updated_by: string | null; updated_at: string }
export interface Profiles { profiles: EnvProfile[]; assignments: EnvAssignment[]; groups: { instance: string; path: string }[]; default: number }
export interface QueueKey {
  key: string; title: string | null; projects: number; prod: number; response: Response; kev_added: string | null; certfr: string | null;
  certfr_published: string | null; contested: boolean; sources: Record<string, { vector: string; score: number }>;
}
export interface CertQueue {
  threats: QueueKey[]; contested: QueueKey[]; proposals: Decision[]; lapsed: Decision[]; expiring: Decision[];
  counts: Record<"threats" | "contested" | "proposals" | "lapsed" | "expiring", number>; total: number;
}
