"""Everything a run reads from GitLab, loaded once and in batches: ~8 calls per analysis."""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from functools import wraps
from typing import Any, NamedTuple, TypeVar
from urllib.parse import quote

import httpx
import yaml
from periskope_clients.gitlab import GitLab, SourceDown
from periskope_clients.sonar import SonarQube
from periskope_core.models import Outcome

T = TypeVar("T")


class TeamYaml(yaml.SafeLoader):
    """A file a team writes, read without aliases: a few lines of them expand to gigabytes once the evidence is written out."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise yaml.YAMLError("alias YAML refusé")
        return super().compose_node(parent, index)


MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 40
# The fallback listing, when git cannot fetch the trees: up to 50 000 entries (100 per request) and 120 seconds,
# well inside the analysis' own 300 s. GitLab lists folders before files, so a cut listing misses files first.
MAX_TREE_ENTRIES = 50_000
MAX_TREE_SECONDS = 120
# Files whose path is fixed are read by name: a cut listing never hides them.
FIXED_FILES = (".gitignore", ".pre-commit-config.yaml", ".editorconfig", "lefthook.yml", ".husky/pre-commit",
               "CODEOWNERS", ".gitlab/CODEOWNERS", "docs/CODEOWNERS", "SECURITY.md", ".gitlab/SECURITY.md", "docs/SECURITY.md")
SONAR_METRICS = "ncloc,vulnerabilities,security_hotspots,security_hotspots_reviewed,duplicated_lines_density"
DOCKERFILE = r"(^|/)(Docker|Container)file[^/]*$"
# One FROM line: its image, its stage name. Blanks only, never \s: across lines, a file of empty lines takes the square of its length.
FROM = re.compile(r"^[ \t]*FROM[ \t]+(?:--platform=\S+[ \t]+)?(\S+)(?:[ \t]+AS[ \t]+(\S+))?", re.IGNORECASE | re.MULTILINE)
# The files repository checks read: security docs, Dockerfiles, CODEOWNERS, pre-commit config.
READ_FILES = (r"(^|/)(SECURITY|PATCH[_-]?POLICY|security[_-]policy)(\.md|\.rst|\.txt)?$|(^|/)(Docker|Container)file[^/]*$|^(\.gitlab/|docs/)?CODEOWNERS$|^\.pre-commit-config\.yaml$"
              # Where dependencies come from: lock files and the package managers' registry settings.
              r"|(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|uv\.lock|poetry\.lock|Pipfile\.lock|requirements[^/]*\.txt|\.npmrc|\.yarnrc\.yml"
              r"|pip\.conf|settings\.xml|pom\.xml|build\.gradle(\.kts)?|settings\.gradle(\.kts)?|go\.mod)$")
LIVE_DAYS = 90
# Sample, vendored and generated code is not the product: repository checks never judge the project on it.
NOT_PRODUCT = re.compile(r"(^|/)(examples?|samples?|demos?|vendor|third[_-]?party|node_modules|testdata|fixtures)/", re.IGNORECASE)

# Report types of the branch's last pipelines, apart from the project query: a large monorepo's pipeline lists ~1 200
# artifacts, and 20 pipelines of them made gitlab.com give up after 60 s, failing the whole analysis.
ARTIFACTS_QUERY = """
query($path: ID!, $branch: String!) {
  project(fullPath: $path) { pipelines(ref: $branch, first: 5) { nodes { jobArtifacts { fileType } } } }
}
"""
# One query for the project's settings, protections, variables, members, MRs, pipelines and vulnerabilities.
PROJECT_QUERY = """
query($path: ID!, $branch: String!, $since: Time!) {
  project(fullPath: $path) {
    id archived visibility topics lastActivityAt
    onlyAllowMergeIfPipelineSucceeds
    secretPushProtectionEnabled # ee
    repository { empty rootRef commit(ref: $branch) { sha } }
    complianceFrameworks { nodes { name } } # ee
    branchRules { nodes { name isDefault branchProtection {
      allowForcePush pushAccessLevels { nodes { accessLevel } } mergeAccessLevels { nodes { accessLevel } } }
      approvalRules { nodes { approvalsRequired } } # ee
    } }
    ciVariables(first: 100) { nodes { key masked hidden variableType } }
    pipelineSchedules(first: 20) { nodes { active cron ref } }
    projectMembers(first: 100) { nodes { accessLevel { integerValue } user { username bot } } }
    mergeRequests(state: merged, mergedAfter: $since, first: 100, sort: MERGED_AT_DESC) { nodes {
      createdAt mergedAt sourceBranch author { username bot } mergeUser { username bot }
      autoMergeEnabled mergeWhenPipelineSucceeds labels { nodes { title } } approvedBy { nodes { username } } } }
    pipelines(ref: $branch, first: 20) { nodes {
      status createdAt finishedAt
      testReportSummary { total { count } testSuites { nodes { name totalCount } } } } }
    vulnerabilities(state: [DETECTED, CONFIRMED], first: 100) { nodes { reportType severity title detectedAt identifiers { externalType externalId } } } # ee
    vulnerabilitySeveritiesCount(state: [DETECTED, CONFIRMED]) { critical high medium low info unknown } # ee
  }
}
"""



def project_query(enterprise: bool) -> str:
    """Fields marked `# ee` exist only on GitLab EE; a CE instance rejects the whole query with them."""
    return PROJECT_QUERY if enterprise else "\n".join(line for line in PROJECT_QUERY.splitlines() if not line.endswith("# ee"))


BLOBS_QUERY = """
query($path: ID!, $ref: String!, $paths: [String!]!) {
  project(fullPath: $path) { repository { blobs(ref: $ref, paths: $paths) { nodes { path rawSize rawTextBlob } } } }
}
"""


# The security policies that apply to the project, its own and those its groups enforce (a centralized policy comes from the group
# the instance designates): scans and CI jobs injected into every pipeline, merge request approval settings. Ultimate only, apart
# from the main query: a GitLab that lacks one of these fields rejects this query alone.
POLICY_FIELDS = "nodes { name enabled yaml source { ... on GroupSecurityPolicySource { inherited namespace { fullPath } } ... on ProjectSecurityPolicySource { project { fullPath } } } }"
POLICY_QUERY = """
query($path: ID!) {
  project(fullPath: $path) {
    scan: scanExecutionPolicies(relationship: INHERITED, includeUnscoped: false, first: 50) { %s }
    pipeline: pipelineExecutionPolicies(relationship: INHERITED, includeUnscoped: false, first: 50) { %s }
    approval: approvalPolicies(relationship: INHERITED, includeUnscoped: false, first: 50) { %s }
  }
}
""" % ((POLICY_FIELDS,) * 3)
POLICY_KINDS = ("scan", "pipeline", "approval")


# Jobs that really ran (succeeded or failed; skipped, manual and cancelled ones did not) in the last pipelines of any ref
# (merge requests included), of the branch and of tags (release-only jobs). Apart from the main query: its failure breaks nothing else.
JOBS_QUERY = """
query($path: ID!, $branch: String!) {
  project(fullPath: $path) {
    any: pipelines(first: 10) { nodes { ...ran } }
    branch: pipelines(ref: $branch, first: 10) { nodes { ...ran } }
    tags: pipelines(scope: TAGS, first: 5) { nodes { ...ran } }
  }
}
fragment ran on Pipeline { jobs(statuses: [SUCCESS, FAILED], first: 100) { nodes { name failureMessage } pageInfo { hasNextPage } } }
"""


# The jobs of the branch's and the tags' last pipelines with what the supply-chain checks read: their stage, the runner's executor (one
# fresh pod per job with Kubernetes) and their artifacts' expiry (archived reports). Apart from the main query, like the others.
SUPPLY_QUERY = """
query($path: ID!, $branch: String!) {
  project(fullPath: $path) {
    branch: pipelines(ref: $branch, first: 5) { nodes { ...supply } }
    tags: pipelines(scope: TAGS, first: 3) { nodes { ...supply } }
  }
}
fragment supply on Pipeline { createdAt jobs(statuses: [SUCCESS, FAILED], first: 100) { nodes {
  id name status finishedAt failureMessage stage { name } runnerManager { executorName } artifacts { nodes { name fileType expireAt } } } } }
"""
# The group's security project (the nearest group that has one counts): the organisation's attestation, the annual review, the
# incident register (GitLab incidents) and the independent rebuild reports.
ATTESTATION_PROJECT, ATTESTATION_FILE, REVIEW_FILE = "securite", "organisation.yaml", "revue-annuelle.yaml"
INCIDENT_DAYS = 365
SIGNED_COMMITS = 20
# Merged MRs and the jobs of the pipeline that ran on each before its merge: was the new code analysed.
MR_PIPELINES_QUERY = """
query($path: ID!, $since: Time!) {
  project(fullPath: $path) { mergeRequests(state: merged, mergedAfter: $since, first: 20, sort: MERGED_AT_DESC) { nodes {
    iid author { bot } headPipeline { source jobs(first: 100) { nodes { name status } } } } } }
}
"""


def ran(job: dict) -> bool:
    """A failed job ran only when its own script failed: a runner, timeout or scheduling failure means the tool never ran to the end."""
    message = job.get("failureMessage")
    return not message or "script failure" in message


class Tree(NamedTuple):
    """Blob paths at the commit, whether the listing was cut short, and how many entries (files and folders) were read."""
    paths: list[str]
    truncated: bool
    entries: int


def once[T](fn: Callable[..., Awaitable[T]]) -> Callable[..., Awaitable[T]]:
    """Memoize an accessor per Context: concurrent checks share one in-flight call."""
    @wraps(fn)
    def wrapper(self: Context) -> Awaitable[T]:
        cache = self._cache
        if fn.__name__ not in cache:
            cache[fn.__name__] = asyncio.ensure_future(fn(self))
        return cache[fn.__name__]
    return wrapper


def nodes(obj: dict[str, Any] | None, key: str) -> list[dict[str, Any]] | None:
    """A connection's nodes; None when GitLab returned nothing for it (not licensed, no right)."""
    conn = (obj or {}).get(key)
    return None if conn is None else conn.get("nodes") or []


def strip_disabled(ci: dict[str, Any]) -> dict[str, Any]:
    """Drop jobs a variable disables (SAST_DISABLED: "true" and the like) and hidden templates."""
    variables = {k: str(v.get("value", v) if isinstance(v, dict) else v).lower() for k, v in (ci.get("variables") or {}).items()}
    disabled = {k.removesuffix("_DISABLED").lower() for k, v in variables.items() if k.endswith("_DISABLED") and v in ("true", "1", "yes")}
    jobs = {}
    for name, job in ci.items():
        if not isinstance(job, dict) or name.startswith(".") or "script" not in job and "trigger" not in job and "extends" not in job:
            continue
        if any(d and (d in name.lower() or d.replace("_", "-") in name.lower()) for d in disabled):
            continue
        jobs[name] = job
    return jobs


class Context:
    def __init__(self, gl: GitLab, path: str, project_id: int, branch: str, sha: str, *, enterprise: bool = True,
                 sonar: SonarQube | None = None, sonar_key: str | None = None, tracking: dict[str, Any] | None = None,
                 now: datetime | None = None, stores: frozenset[str] = frozenset()):
        self.gl, self.path, self.project_id, self.branch, self.sha, self.enterprise = gl, path, project_id, branch, sha, enterprise
        self.sonar, self.sonar_key = sonar, sonar_key
        # The hosts of the workspace's Harbor and Nexus (settings.stores).
        self.stores = stores
        # What Periskope already keeps on the project, read by the collector: {dt, bricks, followed, ledger}; None when not read.
        # followed: the project's vulnerabilities are measured, i.e. a GitLab security report or Dependency-Track was read for it,
        # with or without findings. A clean project is followed (its ledger is empty and nothing in it is late); a project never
        # read is not, and its ledger.* checks say unknown rather than pass on an empty ledger.
        self.tracking = tracking
        self.now = now or datetime.now(UTC)
        self._cache: dict[str, asyncio.Future[Any]] = {}

    @property
    def api(self) -> str:
        return f"/projects/{self.project_id}"

    @once
    async def project(self) -> dict[str, Any] | None:
        since = (self.now - timedelta(days=LIVE_DAYS)).isoformat()
        data = await self.gl.graphql(project_query(self.enterprise), path=self.path, branch=self.branch, since=since)
        return (data or {}).get("project")

    @once
    async def approvals(self) -> dict[str, Any] | None:
        return await self.gl.get(f"{self.api}/approvals")

    @once
    async def access_tokens(self) -> list[dict[str, Any]] | None:
        return await self.gl.get(f"{self.api}/access_tokens", state="active")

    @once
    async def ci_jobs(self) -> dict[str, Any] | None:
        """The merged CI of the branch, as jobs; {} when there is no CI, None when unreadable."""
        lint = await self.gl.get(f"{self.api}/ci/lint", content_ref=self.sha, dry_run="false", include_jobs="false")
        if lint is None:
            return None
        merged = lint.get("merged_yaml")
        if not merged:
            return {} if not lint.get("valid") and any("does not exist" in e or "Please provide content" in e for e in lint.get("errors", [])) else None
        # Never executed: read in safe mode, size capped by GitLab's own limit.
        return strip_disabled(yaml.safe_load(merged) or {})

    @once
    async def policies(self) -> dict[str, list[dict[str, Any]]] | None:
        """Enabled security policies by kind (scan, pipeline, approval), each with its parsed YAML and who enforces it; None when
        unreadable (GitLab without Ultimate, or older than these fields)."""
        if not self.enterprise:
            return None
        project = ((await self.gl.graphql(POLICY_QUERY, path=self.path)) or {}).get("project")
        if not project or any(project.get(k) is None for k in POLICY_KINDS):
            return None
        out: dict[str, list[dict[str, Any]]] = {}
        for kind in POLICY_KINDS:
            out[kind] = []
            for p in nodes(project, kind) or []:
                if not p.get("enabled"):
                    continue
                src = p.get("source") or {}
                by = (f"le groupe {src['namespace']['fullPath']}" if src.get("namespace")
                      else f"le projet de politiques {src['project']['fullPath']}" if src.get("project") else "une politique")
                try:
                    body = yaml.safe_load(p.get("yaml") or "") or {}
                except yaml.YAMLError:
                    body = {}
                out[kind].append({"name": p["name"], "by": by, "yaml": body if isinstance(body, dict) else {}})
        return out

    async def policies_digest(self) -> str:
        """What the scanner checks read of the policies, as a short hash ("" without any): a policy added or removed by an
        administrator changes the result at the same commit."""
        p = await self.policies()
        if not p or not (p["scan"] or p["pipeline"]):
            return ""
        return hashlib.sha256(json.dumps([p["scan"], p["pipeline"]], sort_keys=True, default=str).encode()).hexdigest()[:16]

    @once
    async def ran_jobs(self) -> tuple[set[str], bool] | None:
        """Names of the jobs that ran in the last pipelines, and whether a pipeline had more jobs than were read."""
        data = await self.gl.graphql(JOBS_QUERY, path=self.path, branch=self.branch)
        project = (data or {}).get("project") or {}
        if project.get("any") is None:
            return None
        jobs = [p.get("jobs") or {} for alias in ("any", "branch", "tags") for p in nodes(project, alias) or []]
        return ({j["name"] for js in jobs for j in js.get("nodes") or [] if ran(j)}, any((js.get("pageInfo") or {}).get("hasNextPage") for js in jobs))

    def dt_silent(self) -> bool:
        """Dependency-Track is configured for the workspace but nothing of it was read: what it would prove is unknown, not missing."""
        return bool(self.tracking and self.tracking.get("dt_configured") and not self.tracking.get("dt"))

    def dt_sboms(self) -> list[str]:
        """Versions of the project running in a Dependency-Track tree with their SBOM: Dependency-Track analyses their components."""
        return sorted({f"{b['tree']} : {b['version'] or '?'}" for b in (self.tracking or {}).get("bricks", []) if b["running"] and b["sbom"]})

    @once
    async def tree(self) -> Tree | None:
        """The whole listing from one git fetch of the trees; the paginated API, capped, only when git cannot read it."""
        if (paths := await self.gl.ls_files(self.path, self.sha, MAX_TREE_SECONDS)) is not None:
            return Tree(paths, False, len(paths))
        res = await self.gl.pages(f"{self.api}/repository/tree", recursive="true", ref=self.sha, pagination="keyset",
                                  max_pages=MAX_TREE_ENTRIES // 100, max_seconds=MAX_TREE_SECONDS)
        if res is None:
            return None
        items, truncated = res
        return Tree([i["path"] for i in items if i["type"] == "blob"], truncated, len(items))

    @once
    async def blobs(self) -> dict[str, str] | None:
        """Every file a repository check reads, in one call: the fixed paths by name, the others found in the listing.
        Files over the size cap come back empty. None when GitLab does not answer."""
        tree = await self.tree()
        rx = re.compile(READ_FILES, re.IGNORECASE)
        listed = [p for p in (tree.paths if tree else []) if rx.search(p) and p not in FIXED_FILES]
        data = await self.gl.graphql(BLOBS_QUERY, path=self.path, ref=self.sha, paths=[*FIXED_FILES, *listed][:MAX_FILES])
        found = nodes(((data or {}).get("project") or {}).get("repository"), "blobs")
        if found is None:
            return None
        return {b["path"]: (b["rawTextBlob"] or "") if int(b.get("rawSize") or 0) <= MAX_FILE_BYTES else "" for b in found}

    async def files(self, paths: list[str]) -> dict[str, str]:
        files = await self.blobs() or {}
        return {p: files[p] for p in paths if p in files}

    async def has(self, path: str) -> bool | None:
        """Whether a file at one of FIXED_FILES exists, read by name whatever the size of the repository."""
        files = await self.blobs()
        return None if files is None else path in files

    async def find(self, pattern: str) -> list[str] | None:
        """Paths matching the pattern in the listing, plus the fixed paths read by name (found even past a cut)."""
        tree = await self.tree()
        if tree is None:
            return None
        rx = re.compile(pattern, re.IGNORECASE)
        listed = set(tree.paths)  # a monorepo lists 100 000 paths: no list scan per file
        named = [p for p in await self.blobs() or {} if p not in listed]
        return [p for p in [*tree.paths, *named] if rx.search(p) and not NOT_PRODUCT.search(p)]

    async def partial(self, absent: str) -> Outcome | None:
        """When the listing was cut, what was not found may be in the part not read: unknown, saying how much was read.
        None when the listing is whole, and the absence can be concluded."""
        tree = await self.tree()
        if tree is None:
            return Outcome.unknown("arborescence illisible")
        if not tree.truncated:
            return None
        def num(x: int) -> str:
            return f"{x:,}".replace(",", " ")
        files = f"{num(len(tree.paths))} fichier{'s' if len(tree.paths) > 1 else ''}"
        return Outcome.unknown(f"{absent} dans la partie lue de l'arborescence : {num(tree.entries)} entrées lues ({files}), "
                               f"la suite n'a pas été lue (limite de {num(MAX_TREE_ENTRIES)} entrées ou {MAX_TREE_SECONDS} s)",
                               entries_read=tree.entries, files_read=len(tree.paths), truncated=True)

    # SonarQube of the instance, when it has one and the project has a key.
    @once
    async def sonar_measures(self) -> dict[str, float] | None:
        data = await self.sonar.get("/measures/component", component=self.sonar_key, metricKeys=SONAR_METRICS)
        if data is None:
            return None
        return {m["metric"]: float(m["value"]) for m in data["component"].get("measures", []) if "value" in m}

    @once
    async def sonar_analysis(self) -> dict[str, Any] | None:
        """The latest analysis {key, date}; {} when never analysed, None when the project is absent from SonarQube."""
        data = await self.sonar.get("/project_analyses/search", project=self.sonar_key, ps=1)
        if data is None:
            return None
        return (data.get("analyses") or [{}])[0]

    @once
    async def sonar_gate(self) -> list[dict[str, Any]] | None:
        gate = await self.sonar.get("/qualitygates/get_by_project", project=self.sonar_key)
        if gate is None:
            return None
        detail = await self.sonar.get("/qualitygates/show", name=gate["qualityGate"]["name"])
        return None if detail is None else detail.get("conditions", [])

    @once
    async def sonar_treated(self) -> int | None:
        """Issues marked false positive or accepted: proof that findings are triaged."""
        data = await self.sonar.get("/issues/search", componentKeys=self.sonar_key, resolutions="FALSE-POSITIVE,WONTFIX", ps=1)
        return None if data is None else int(data.get("total", data.get("paging", {}).get("total", 0)))

    # Shortcuts over the main query.
    async def default_rule(self) -> dict[str, Any] | None:
        rules = nodes(await self.project(), "branchRules")
        if rules is None:
            return None
        return next((r for r in rules if r["name"] == self.branch), None) or next((r for r in rules if r.get("isDefault")), None)

    async def pipelines(self) -> list[dict[str, Any]] | None:
        return nodes(await self.project(), "pipelines")

    async def merged_mrs(self) -> list[dict[str, Any]] | None:
        return nodes(await self.project(), "mergeRequests")

    @once
    async def supply_jobs(self) -> dict[str, list[dict[str, Any]]] | None:
        """Jobs of the branch's last 5 pipelines and of the last 3 tag pipelines, newest first, each with its pipeline's date."""
        try:
            data = await self.gl.graphql(SUPPLY_QUERY, path=self.path, branch=self.branch)
        except SourceDown:
            return None
        project = (data or {}).get("project")
        if project is None:
            return None
        return {alias: [{**j, "pipeline_at": p.get("createdAt")} for p in nodes(project, alias) or [] for j in (p.get("jobs") or {}).get("nodes") or []]
                for alias in ("branch", "tags")}

    async def artifact_file(self, job_id: str, path: str) -> Any | None:
        """A JSON file inside a job's artifacts archive (GitLab serves it alone); None when absent or unreadable."""
        number = job_id.rsplit("/", 1)[-1]
        try:
            return await self.gl.get(f"{self.api}/jobs/{number}/artifacts/{path}")
        except (ValueError, httpx.HTTPError):
            return None

    @once
    async def commit_signatures(self) -> list[dict[str, Any]] | None:
        """The branch's last commits with GitLab's verification of their signature (None: unsigned)."""
        commits = await self.gl.get(f"{self.api}/repository/commits", ref_name=self.branch, per_page=SIGNED_COMMITS)
        if commits is None:
            return None
        if not commits:
            return []
        fields = " ".join(f'c{i}: commit(ref: "{c["id"]}") {{ sha signature {{ verificationStatus }} }}' for i, c in enumerate(commits) if re.fullmatch(r"[0-9a-f]{40,64}", c["id"]))
        data = await self.gl.graphql(f"query($path: ID!) {{ project(fullPath: $path) {{ repository {{ {fields} }} }} }}", path=self.path)
        repo = ((data or {}).get("project") or {}).get("repository")
        if repo is None:
            return None
        by_sha = {v["sha"]: (v.get("signature") or {}).get("verificationStatus") for v in repo.values() if v}
        return [{"sha": c["id"], "title": c.get("title", ""), "author": c.get("author_name"), "status": by_sha.get(c["id"])} for c in commits]

    @once
    async def security_project(self) -> dict[str, Any] | None:
        """The nearest group's security project: {group, files: {name: text}, incidents: [...]}; None when no group above has one."""
        groups = ["/".join(self.path.split("/")[:n]) for n in range(len(self.path.split("/")) - 1, 0, -1)]
        groups = [g for g in groups if re.fullmatch(r"[\w.\-/]+", g)]
        if not groups:
            return None
        since = (self.now - timedelta(days=INCIDENT_DAYS)).isoformat()
        fields = " ".join(
            f'g{i}: project(fullPath: "{g}/{ATTESTATION_PROJECT}") {{ repository {{ blobs(ref: "HEAD", paths: ["{ATTESTATION_FILE}", "{REVIEW_FILE}"]) {{ nodes {{ path rawTextBlob }} }} }}'
            f' issues(types: [INCIDENT], createdAfter: "{since}", first: 100, sort: CREATED_DESC) {{ nodes {{ iid title state createdAt closedAt severity description'
            f' labels {{ nodes {{ title }} }} }} }} }}' for i, g in enumerate(groups))
        data = await self.gl.graphql(f"query {{ {fields} }}") or {}
        for i, g in enumerate(groups):
            found = data.get(f"g{i}")
            if found is None:
                continue
            blobs = ((found.get("repository") or {}).get("blobs") or {}).get("nodes") or []
            return {"group": g, "files": {b["path"]: b.get("rawTextBlob") or "" for b in blobs},
                    "incidents": (found.get("issues") or {}).get("nodes") if found.get("issues") is not None else None}
        return None

    async def attestation(self) -> tuple[str, str] | None:
        """The security attestation of the nearest group that has a security project (group path, file text)."""
        sec = await self.security_project()
        return (sec["group"], sec["files"][ATTESTATION_FILE]) if sec and sec["files"].get(ATTESTATION_FILE) else None

    @once
    async def mr_pipelines(self) -> list[dict[str, Any]] | None:
        """The last merged MRs with the jobs of their own pipeline (what ran on their change before the merge)."""
        since = (self.now - timedelta(days=LIVE_DAYS)).isoformat()
        data = await self.gl.graphql(MR_PIPELINES_QUERY, path=self.path, since=since)
        return nodes((data or {}).get("project"), "mergeRequests")

    async def rebuild_report(self) -> Any | None:
        """The independent rebuild report of this project, left by the security project's « reconstruction » job; None when absent."""
        sec = await self.security_project()
        if not sec:
            return None
        project = quote(f"{sec['group']}/{ATTESTATION_PROJECT}", safe="")
        try:
            return await self.gl.get(f"/projects/{project}/jobs/artifacts/main/raw/periskope/reconstruction/{self.path.replace('/', '__')}.json",
                                     job="reconstruction")
        except (ValueError, httpx.HTTPError):
            return None

    @once
    async def artifact_types(self) -> set[str] | None:
        """Report types produced by the branch's last 5 pipelines (sast, dast, cyclonedx, junit…)."""
        try:
            data = await self.gl.graphql(ARTIFACTS_QUERY, path=self.path, branch=self.branch)
        except SourceDown:
            return None  # the project itself was read: only the checks that need reports are unknown
        pipelines = nodes((data or {}).get("project"), "pipelines")
        if pipelines is None:
            return None
        return {a["fileType"].lower() for p in pipelines for a in p.get("jobArtifacts") or []}

