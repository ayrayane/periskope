"""ARQ worker for one GitLab instance: it only takes its own queue, collect:<instance>."""
from __future__ import annotations

import json
from typing import Any

import httpx
import structlog
from arq.connections import RedisSettings
from arq.worker import func
from periskope_clients.gitlab import GitLab, SourceDown
from periskope_clients.sonar import SonarQube
from periskope_core.settings import env, instances, queue, secret, stores
from periskope_db import connect, runs
from periskope_db.bootstrap import bootstrap
from prometheus_client import Counter, start_http_server

from periskope_collector.analysis import analyse
from periskope_collector.ratelimit import Bucket
from periskope_collector.sync import memberships, sync_projects

MEMBERSHIP_TTL_S = 900
BRANCHES_TTL_S = 120
INSTANCE = env("INSTANCE", "")
log = structlog.get_logger()
RESPONSES = Counter("periskope_gitlab_responses", "GitLab API responses by HTTP status (0: unreachable)", ["instance", "code"])


async def startup(ctx: dict[str, Any]) -> None:
    registry = instances()
    instance = registry[INSTANCE]
    ctx["instance"] = instance
    ctx["db"] = await connect(min_size=2, max_size=10)
    await bootstrap(ctx["db"], registry)
    bucket = Bucket(ctx["redis"], instance.slug, instance.rate_per_min)
    start_http_server(int(env("METRICS_PORT", "9100")))
    ctx["gl"] = GitLab(instance.url, secret(f"gitlab-token-{instance.slug}") / "token", acquire=bucket.acquire, verify=instance.ca_file or True,
                       on_response=lambda code: RESPONSES.labels(instance.slug, str(code)).inc())
    ctx["sonar"] = SonarQube(instance.sonar_url, secret(f"sonar-token-{instance.slug}") / "token", verify=instance.ca_file or True) if instance.sonar_url else None
    await check_tokens(ctx)


async def check_tokens(ctx: dict[str, Any]) -> None:
    """Is each token accepted, not merely mounted (a synced Secret can hold a token the source refuses): at start, at each
    sync and when an admin asks, one call each. Never blocks the start; the administration shows the state and the scheduler alerts once."""
    slug = ctx["instance"].slug
    try:
        gitlab = await ctx["gl"].token_state()
        sonar = await ctx["sonar"].token_state() if ctx["sonar"] else None
    except OSError:
        # The token file itself is missing or unreadable: the runs will say so; the state stays as last checked.
        log.exception("token_unreadable", instance=slug)
        return
    await ctx["db"].execute(
        "UPDATE gitlab_instances SET token_state = $2, token_checked_at = now(), sonar_token_state = $3,"
        " sonar_token_checked_at = CASE WHEN $3::text IS NULL THEN NULL ELSE now() END WHERE slug = $1", slug, gitlab, sonar)
    for source, state in (("gitlab", gitlab), ("sonar", sonar)):
        if state == "refused":
            log.error("token_refused", instance=slug, source=source)
        elif state == "unknown":
            log.warning("token_unchecked", instance=slug, source=source)


async def shutdown(ctx: dict[str, Any]) -> None:
    await ctx["gl"].aclose()
    if ctx["sonar"]:
        await ctx["sonar"].aclose()
    await ctx["db"].close()


async def run_analysis(ctx: dict[str, Any], run_id: int) -> None:
    await analyse(ctx["db"], ctx["gl"], run_id, enterprise=ctx["instance"].enterprise, sonar=ctx["sonar"],
                  stores=stores(ctx["instance"]))


async def analyse_project(ctx: dict[str, Any], project_id: int, trigger: str, requested_by: str | None = None) -> int | None:
    """Webhook, nightly and admin « analyse all » runs: create the run on the default branch when it fires, then analyse."""
    branch = await ctx["db"].fetchval("SELECT default_branch FROM projects WHERE id = $1 AND enabled", project_id)
    if not branch:
        return None
    try:
        run_id = await runs.create(ctx["db"], project_id, branch, trigger, requested_by)
    except runs.AlreadyActive:
        return None
    await run_analysis(ctx, run_id)
    return run_id


async def run_sync(ctx: dict[str, Any]) -> dict[str, int]:
    await check_tokens(ctx)
    return await sync_projects(ctx["db"], ctx["gl"], ctx["instance"])


async def resolve_memberships(ctx: dict[str, Any], sub: str, username: str, email: str | None) -> None:
    found = await memberships(ctx["gl"], username, email, match=env("IDENTITY_MATCH", "verified_email"),
                              ldap_only=env("GITLAB_LDAP_ONLY", "false") == "true")
    value = found or {"groups": [], "projects": []}
    slug = ctx["instance"].slug
    await ctx["redis"].set(f"members:{sub}:{slug}", json.dumps(value), ex=MEMBERSHIP_TTL_S)
    if found:
        # GitLab's member events name the GitLab account: this index finds whose cached rights to drop (scheduler gitlab_hook).
        index = f"members-of:{slug}:{found['username'].lower()}"
        await ctx["redis"].sadd(index, sub)
        await ctx["redis"].expire(index, MEMBERSHIP_TTL_S)


async def list_branches(ctx: dict[str, Any], project_id: int) -> None:
    """The repository's real branches, for the branch picker and the 422 on an unknown branch."""
    gitlab_id = await ctx["db"].fetchval("SELECT gitlab_id FROM projects WHERE id = $1", project_id)
    found = await ctx["gl"].pages(f"/projects/{gitlab_id}/repository/branches", max_pages=20) if gitlab_id else None
    branches = [{"name": b["name"], "default": b["default"], "protected": b["protected"], "committed_at": b["commit"]["committed_date"]}
                for b in (found[0] if found else [])]
    await ctx["redis"].set(f"branches:{project_id}", json.dumps(branches), ex=BRANCHES_TTL_S)


async def track_issues(ctx: dict[str, Any]) -> int:
    """Where the issues opened from Periskope stand, while their CVE is open: opened or closed, who holds them, how many merge requests are
    tied to them. An issue the service token does not see (confidential, below Reporter) keeps no state: unknown, not « nobody »."""
    db, rows = ctx["db"], await ctx["db"].fetch(
        "SELECT p.id, p.gitlab_id, array_agg(DISTINCT i.iid) AS iids FROM cve_issues i JOIN projects p ON p.id = i.project_id WHERE p.instance = $1 AND p.enabled"
        " AND EXISTS (SELECT 1 FROM vuln_ledger l WHERE l.project_id = i.project_id AND l.key = i.key AND l.closed_at IS NULL) GROUP BY p.id ORDER BY p.id", ctx["instance"].slug)
    unread = 0
    for r in rows:
        found: dict[int, dict] = {}
        try:
            for start in range(0, len(r["iids"]), 100):
                page = await ctx["gl"].get(f"/projects/{r['gitlab_id']}/issues", per_page=100, **{"iids[]": r["iids"][start:start + 100]})
                found |= {i["iid"]: i for i in page or []}
        except (SourceDown, httpx.HTTPStatusError) as e:
            # A project GitLab cannot serve does not hide those after it, and keeps what was last read; three in a row, GitLab itself is down.
            log.warning("issues_unread", project=r["id"], error=str(e))
            if (unread := unread + 1) == 3:
                raise
            continue
        unread = 0
        await db.executemany(
            "UPDATE cve_issues SET state = $3, assignees = $4, mrs = $5, read_at = now() WHERE project_id = $1 AND iid = $2",
            [(r["id"], iid, (i := found.get(iid, {})).get("state"), [a["username"] for a in i.get("assignees") or []], i.get("merge_requests_count") or 0) for iid in r["iids"]])
    return len(rows)


class WorkerSettings:
    # Sync, memberships and branches are queued under fixed job ids; a kept result would block the next refresh once the cache expires.
    functions = (run_analysis, analyse_project, func(run_sync, keep_result=0), func(resolve_memberships, keep_result=0), func(list_branches, keep_result=0), func(check_tokens, keep_result=0), func(track_issues, keep_result=0))
    on_startup = startup
    on_shutdown = shutdown
    queue_name = queue(INSTANCE)
    redis_settings = RedisSettings.from_dsn(env("VALKEY_URL", "redis://localhost:6379"))
    max_jobs = int(env("COLLECTOR_CONCURRENCY", "20"))
    job_timeout = 600
    # A run's own deadline is 5 minutes; ARQ only retries a job that crashed the worker.
    max_tries = 2
