"""One analysis: load the project once, reuse what its commit already proved, run the rest, score, store."""
from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import asyncpg
import periskope_checks
import structlog
from periskope_checks import REGISTRY, run_all
from periskope_checks.context import Context, nodes
from periskope_checks.registry import Depends
from periskope_clients.gitlab import GitLab, SourceDown, run_calls
from periskope_clients.sonar import SonarDown, SonarQube
from periskope_core.models import CheckStatus
from periskope_core.scope import excluded
from periskope_core.scoring import score
from periskope_core.settings import dtrack_of, instances
from periskope_db import deployments, dt, runs, scope
from periskope_db.vulns import HELD

log = structlog.get_logger()
RUN_TIMEOUT_S = 300
def engine_version() -> str:
    """Fingerprint of the check engine's source: a result computed by other code is never reused."""
    root = Path(periskope_checks.__file__).parent
    digest = hashlib.sha256()
    for f in sorted(root.glob("*.py")):
        digest.update(f.name.encode() + f.read_bytes())
    return digest.hexdigest()[:12]


ENGINE_VERSION = engine_version()


# Live data ages without a commit; it is left out of the settings fingerprint.
LIVE_KEYS = {"mergeRequests", "pipelines", "vulnerabilities", "vulnerabilitySeveritiesCount", "lastActivityAt", "repository"}
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def findings(project: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Open vulnerabilities by CVE (by title when GitLab names no CVE), each at its worst severity: what the vulnerability page groups on.
    shortcut: GitLab's first 100, most severe first; past 100 open findings the least severe ones are left out."""
    found = nodes(project, "vulnerabilities")
    if found is None:
        return None
    out: dict[str, dict[str, Any]] = {}
    for v in found:
        cve = next((i["externalId"] for i in v.get("identifiers") or [] if (i.get("externalType") or "").lower() == "cve"), None)
        key, sev = cve or v.get("title") or "?", (v.get("severity") or "").lower()
        sev = sev if sev in SEVERITIES else "unknown"
        # The oldest detection of the key: the correction deadline runs from there.
        seen = min(filter(None, (v.get("detectedAt"), out.get(key, {}).get("detected_at"))), default=None)
        if key not in out or SEVERITIES.index(sev) < SEVERITIES.index(out[key]["severity"]):
            out[key] = {"key": key, "cve": cve is not None, "severity": sev, "title": v.get("title") or key, "type": (v.get("reportType") or "").lower()}
        out[key]["detected_at"] = seen
    return list(out.values())


def settings_hash(project: dict[str, Any], approvals: Any, tokens: Any) -> str:
    stable = {k: v for k, v in project.items() if k not in LIVE_KEYS}
    raw = json.dumps([stable, approvals, [(t.get("name"), t.get("expires_at")) for t in tokens or []]], sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


async def sonar_analysis_id(ctx: Context) -> str | None:
    """The key of the project's latest SonarQube analysis, when SonarQube answers; it is the SonarQube checks' fingerprint."""
    if ctx.sonar is None or not ctx.sonar_key:
        return None
    try:
        analysis = await ctx.sonar_analysis()
    except SonarDown:
        return None
    return (analysis or {}).get("key")


async def scope_for(db: asyncpg.Pool, instance: str, project_id: int) -> tuple[set[str], set[str]]:
    return excluded(await scope.decisions_for(db, instance, project_id), instance, project_id)


async def tracking(db: asyncpg.Pool, instance: str, project_id: int) -> dict[str, Any]:
    """What Periskope already stores about the project, for the checks that read no source: the versions that run (in the delivered
    versions, else its latest SBOM) and its vulnerability ledger."""
    return {
        # Dependency-Track follows the instance once DT holds a project of it.
        "dt": await db.fetchval("SELECT EXISTS (SELECT 1 FROM dt_projects d JOIN projects p ON p.id = d.project_id WHERE p.instance = $1)", instance),
        # Configured for this workspace, yet holding nothing of it: never read, down since, or not fed. Not this project's failure.
        "dt_configured": (i := instances().get(instance)) is not None and dtrack_of(i) is not None,
        "bricks": [dt.brick(b) for b in await dt.running(db, project_id)],
        # Measured, findings or not: vuln_findings is NULL when nothing was read, [] for a clean project (Context.tracking).
        "followed": bool(await db.fetchval("SELECT vuln_findings IS NOT NULL FROM project_status WHERE project_id = $1", project_id)),
        "ledger": [dict(r) for r in await db.fetch(
            f"SELECT response, opened_at, closed_at, deadline_at FROM vuln_ledger l WHERE project_id = $1 AND (closed_at IS NULL OR {HELD})", project_id)],
        # Argo CD follows the instance once one of its applications deploys a project of it; then what this project runs, signatures included.
        "argocd": await db.fetchval("SELECT EXISTS (SELECT 1 FROM deployments d JOIN projects p ON p.id = d.project_id WHERE p.instance = $1)", instance),
        "deployments": await deployments.deployed(db, project_id),
        # Harbor and Nexus: are the stored versions immutable, is each push in the registry's log.
        "storage": await deployments.storage(db, project_id),
    }


async def analyse(db: asyncpg.Pool, gl: GitLab, run_id: int, *, enterprise: bool, sonar: SonarQube | None = None,
                  stores: frozenset[str] = frozenset()) -> None:
    run = await runs.claim(db, run_id)
    if run is None:
        return
    bound = log.bind(run_id=run_id, project=run["path"], branch=run["branch"])
    calls = [0]
    run_calls.set(calls)
    try:
        async with asyncio.timeout(RUN_TIMEOUT_S):
            await _analyse(db, gl, run, enterprise, sonar, stores, calls, bound)
    except SourceDown as e:
        bound.warning("run_failed", error=str(e))
        await runs.fail(db, run_id, str(e))
    except TimeoutError:
        await runs.fail(db, run_id, f"analyse interrompue après {RUN_TIMEOUT_S // 60} minutes")
    except Exception as e:
        bound.exception("run_crashed")
        await runs.fail(db, run_id, f"erreur interne : {type(e).__name__}")
        raise


async def _analyse(db: asyncpg.Pool, gl: GitLab, run: asyncpg.Record, enterprise: bool, sonar: SonarQube | None, stores: frozenset[str],
                   calls: list[int], log: Any) -> None:
    ctx = Context(gl, run["path"], run["gitlab_id"], run["branch"], sha="", enterprise=enterprise, sonar=sonar, sonar_key=run["sonar_key"],
                  tracking=await tracking(db, run["instance"], run["project_id"]), stores=stores)
    project = await ctx.project()
    if project is None:
        raise SourceDown("projet introuvable ou illisible avec le jeton de service")
    commit = ((project.get("repository") or {}).get("commit") or {}).get("sha")
    if not commit:
        await runs.fail(db, run["id"], f"branche {run['branch']} introuvable ou vide")
        return
    ctx.sha = commit

    prior = await runs.reusable(db, run["project_id"], commit)
    reuse = {i: prior for i, r in REGISTRY.items() if r.depends_on == Depends.COMMIT} if prior else {}
    sonar_id = await sonar_analysis_id(ctx)
    if sonar_id and (prior_sonar := await runs.reusable_sonar(db, run["project_id"], sonar_id)):
        # Same SonarQube analysis as a previous run: its SonarQube checks stand.
        reuse |= {i: prior_sonar for i, r in REGISTRY.items() if r.depends_on == Depends.SONAR}
    # The security policies a group or the instance enforces count in the scanner checks: changed, those are judged again.
    policies = await ctx.policies_digest()
    reused_ids = {i for i, source in reuse.items()
                  if (r := source["results"].get(i, {})).get("engine") == ENGINE_VERSION and not r.get("pending") and r.get("policies", "") == policies}
    outcomes = await run_all(ctx, [i for i in REGISTRY if i not in reused_ids])
    approvals, tokens = await ctx.approvals(), await ctx.access_tokens()
    s_hash = settings_hash(project, approvals, tokens)

    # The step to take travels with the result: the API never imports the checks.
    results: dict[str, Any] = {
        i: {"status": o.status, "message": o.message, "engine": ENGINE_VERSION, **({"action": REGISTRY[i].action} if o.status != CheckStatus.PASS else {}),
            **({"pending": True} if o.pending else {}), **({"policies": policies} if policies else {})}
        for i, o in outcomes.items()
    }
    for i in reused_ids:
        results[i] = {**reuse[i]["results"][i], "reused": True}
    excluded_checks, excluded_activities = await scope_for(db, run["instance"], run["project_id"])
    s = score({i: CheckStatus(r["status"]) for i, r in results.items()}, target_level=run["target_level"],
              excluded_checks=excluded_checks, excluded_activities=excluded_activities)
    # A result that was waiting for a pipeline and is judged again may have changed: this run becomes the reference.
    rejudged = prior is not None and any(prior["results"].get(i, {}).get("pending") for i in outcomes)
    same = prior is not None and not rejudged and await db.fetchval(
        "SELECT run_id FROM fingerprints WHERE project_id = $1 AND commit_sha = $2 AND settings_hash = $3 AND sonar_analysis_id IS NOT DISTINCT FROM $4",
        run["project_id"], commit, s_hash, sonar_id)
    await runs.succeed(
        db, run["id"], commit_sha=commit, settings_hash=s_hash, sonar_analysis_id=sonar_id, results=results,
        evidence={i: o.evidence for i, o in outcomes.items() if o.evidence},
        score=s.score, coverage=s.coverage, by_dimension=s.by_dimension,
        statuses={a.activity: {"status": a.status, "to_confirm": a.to_confirm} for a in s.activities},
        reused_from=same or None, gitlab_calls=calls[0], fingerprint_reused=bool(same),
        # None without Ultimate: "not measured", never zero.
        vulns=project.get("vulnerabilitySeveritiesCount"), vuln_findings=findings(project),
    )
    log.info("run_succeeded", score=s.score, coverage=s.coverage, reused=len(reused_ids), calls=calls[0])
