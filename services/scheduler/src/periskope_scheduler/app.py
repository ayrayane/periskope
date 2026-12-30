"""Scheduler: receives every instance's webhooks and runs the nightly tasks. One active replica (Valkey lock)."""
from __future__ import annotations

import asyncio
import hmac
import os
import re
from collections.abc import Callable
from contextlib import asynccontextmanager
from datetime import datetime, time, timedelta
from typing import Any
from urllib.parse import quote
from zoneinfo import ZoneInfo

import asyncpg
import httpx
import structlog
from arq import create_pool
from arq.connections import ArqRedis, RedisSettings
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from periskope_core.settings import env, instances, queue, secret
from periskope_db import connect, decisions, environment, runs, tracking, vulns
from periskope_db import settings as hot
from periskope_db.bootstrap import bootstrap

from periskope_scheduler import dtrack, feeds, tokens

log = structlog.get_logger()
TZ = ZoneInfo(env("TIMEZONE", "Europe/Paris"))
# Absorbs a burst of pushes: the project is analysed once, 10 minutes after the first event.
QUIET = timedelta(minutes=10)
LOCK_KEY, LOCK_TTL_S = "scheduler:lock", 60
TASKS = {"vuln_feeds": "feeds_at", "sync_projects": "sync_at", "catch_up": "catch_up_at", "rollup_history": "rollup_at"}
# A renamed or deleted group moves or removes its projects without a project event of their own.
SYSTEM_EVENTS = {"project_create", "project_rename", "project_transfer", "project_destroy", "group_create", "group_rename", "group_destroy"}
# A member added, removed or changed on a group (…_group) or a project (…_team): that person's next call reads GitLab again.
MEMBER_EVENTS = {"user_add_to_group", "user_remove_from_group", "user_update_for_group",
                 "user_add_to_team", "user_remove_from_team", "user_update_for_team"}
ALERTS_EVERY_S = 300
NIGHTLY_RETRY_AFTER = timedelta(hours=1)
DT_EVERY_S = 3600
# A vulnerability source older than this no longer reports new CVEs (P6).
STALE = timedelta(days=2)
# Past this many CVEs at once (a setting changed, a feed back after a week), one message for all of them; how many projects one names.
MANY, NAMED = 10, 5
# The weekly message leaves on Monday morning.
DIGEST_HOUR = 8

state: dict = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    state["instances"] = instances()
    state["db"] = await connect(min_size=1, max_size=5)
    await bootstrap(state["db"], state["instances"])
    state["arq"] = await create_pool(RedisSettings.from_dsn(env("VALKEY_URL", "redis://localhost:6379")))
    loops = asyncio.create_task(cron_loop()), asyncio.create_task(hold_lock())
    yield
    for loop in loops:
        loop.cancel()
    await state["arq"].aclose()
    await state["db"].close()


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)


async def forget_all_members(arq: ArqRedis, instance: str) -> None:
    keys = [k async for k in arq.scan_iter(f"members:*:{instance}")] + [k async for k in arq.scan_iter(f"members-of:{instance}:*")]
    if keys:
        await arq.delete(*keys)


def webhook_secret(instance: str) -> str:
    return (secret(f"gitlab-webhook-{instance}") / "token").read_text().strip()


@app.post("/hooks/gitlab/{instance}", status_code=202)
async def gitlab_hook(instance: str, request: Request, x_gitlab_token: str = Header("")) -> dict:
    # The same refusal for an unknown workspace: without the secret, nobody learns which ones exist.
    expected = webhook_secret(instance) if instance in state["instances"] else ""
    # An empty secret file must not accept requests that send no token at all.
    if not expected or not hmac.compare_digest(x_gitlab_token.encode(), expected.encode()):
        raise HTTPException(401)
    event = await request.json()
    arq: ArqRedis = state["arq"]
    await arq.set(f"webhook:last:{instance}", int(datetime.now().timestamp()))
    name = event.get("event_name") or event.get("object_kind")
    if name in MEMBER_EVENTS:
        index = f"members-of:{instance}:{(event.get('user_username') or '').lower()}"
        subs = await arq.smembers(index)
        # shortcut: a membership read already running when the event lands writes the old rights back for 15 min; rare, re-read after it if seen.
        await arq.delete(index, *(f"members:{s.decode()}:{instance}" for s in subs))
        log.info("member_event", instance=instance, gitlab_event=name, forgot=len(subs))
        return {"forgot": len(subs)}
    if name in SYSTEM_EVENTS:
        if name in ("group_rename", "group_destroy"):
            # A path freed by a rename or a deletion can come back as another group: nobody keeps rights read under the old one.
            await forget_all_members(arq, instance)
        await arq.enqueue_job("run_sync", _queue_name=queue(instance), _job_id=f"sync:{instance}", _defer_by=timedelta(minutes=2))
        return {"queued": "sync"}
    gitlab_id = (event.get("project") or {}).get("id") or event.get("project_id")
    if not gitlab_id or not relevant(name, event):
        return {"queued": None}
    project_id = await state["db"].fetchval("SELECT id FROM projects WHERE instance = $1 AND gitlab_id = $2 AND enabled", instance, gitlab_id)
    if project_id is None:
        # Created empty, set aside until its first commit: that push brings it in at the next sync rather than at night.
        if await state["db"].fetchval("SELECT true FROM projects WHERE instance = $1 AND gitlab_id = $2 AND excluded_reason = 'projet vide'",
                                      instance, gitlab_id):
            await arq.enqueue_job("run_sync", _queue_name=queue(instance), _job_id=f"sync:{instance}", _defer_by=timedelta(minutes=2))
            return {"queued": "sync"}
        return {"queued": None}
    # shortcut: the job id dedupes events within the quiet window instead of sliding it; a sliding window needs a debounce key.
    await arq.enqueue_job("analyse_project", project_id, "webhook", _queue_name=queue(instance),
                          _job_id=f"hook:{project_id}:{int(datetime.now().timestamp() // QUIET.total_seconds())}", _defer_by=QUIET)
    return {"queued": "analysis"}


def relevant(name: str | None, event: dict) -> bool:
    """Push or merge on the default branch, finished pipeline, project settings change."""
    default = (event.get("project") or {}).get("default_branch")
    if name == "push":
        return event.get("ref") == f"refs/heads/{default}"
    if name == "merge_request":
        attrs = event.get("object_attributes") or {}
        return attrs.get("action") == "merge" and attrs.get("target_branch") == default
    if name == "pipeline":
        attrs = event.get("object_attributes") or {}
        return attrs.get("ref") == default and attrs.get("status") in ("success", "failed")
    return name in ("project_update", "repository_update")


def replica() -> str:
    return os.environ.get("HOSTNAME", "scheduler")


async def hold_lock() -> None:
    """Keeps the lock of the replica that holds it while a long task runs: the administration takes its absence for a stopped scheduler,
    and a second replica would start the same tasks."""
    redis = state["arq"]
    while True:
        await asyncio.sleep(LOCK_TTL_S / 3)
        try:
            if await redis.get(LOCK_KEY) == replica().encode():
                await redis.expire(LOCK_KEY, LOCK_TTL_S)
        except Exception:
            log.exception("lock_not_renewed")


async def cron_loop() -> None:
    """Fires each task at its local time on the replica that holds the lock."""
    me = replica()
    redis = state["arq"]
    while True:
        try:
            held = await redis.set(LOCK_KEY, me, nx=True, ex=LOCK_TTL_S) or await redis.get(LOCK_KEY) == me.encode()
            if held:
                await redis.expire(LOCK_KEY, LOCK_TTL_S)
                now = datetime.now(TZ)
                # Read every loop: an admin's new hours apply without a restart.
                conf = await hot.load(state["db"])
                if dtrack.configured() and await redis.set(f"scheduler:dt:{int(now.timestamp() // DT_EVERY_S)}", 1, nx=True, ex=2 * DT_EVERY_S):
                    await dt_sync()
                # Hourly, or within 20 s of an admin's « Vérifier »: the keys of Dependency-Track.
                if await redis.getdel(tokens.ASKED) or await redis.set(f"scheduler:tokens:{int(now.timestamp() // DT_EVERY_S)}", 1, nx=True, ex=2 * DT_EVERY_S):
                    log.info("tokens", **{f"{x['source']}:{x['host']}": x["state"] for x in await tokens.refresh(redis)})
                # Where the issues opened from Periskope stand, read by each workspace's collector: the scheduler holds no GitLab token.
                if await redis.set(f"scheduler:issues:{int(now.timestamp() // DT_EVERY_S)}", 1, nx=True, ex=2 * DT_EVERY_S):
                    for slug in state["instances"]:
                        await redis.enqueue_job("track_issues", _queue_name=queue(slug), _job_id=f"issues:{slug}")
                if await redis.set(f"scheduler:alerts:{int(now.timestamp() // ALERTS_EVERY_S)}", 1, nx=True, ex=2 * ALERTS_EVERY_S):
                    await retry_nightly()
                    log.info("decisions", **await decisions.lapse(state["db"]))
                    log.info("ledger", **await vulns.ledger(state["db"]))
                    await alerts()
                for task, field in TASKS.items():
                    key = f"scheduler:done:{task}:{now.date()}"
                    if now.time() >= time.fromisoformat(getattr(conf, field)) and await redis.set(key, 1, nx=True, ex=2 * 86400):
                        log.info("task_start", task=task)
                        try:
                            await globals()[task]()
                        except Exception:
                            # Not done after all: the next loop, 20 s later, tries again. The tasks after it do not wait for it: a feed that
                            # cannot be read must not stop the synchronisation and the nightly review.
                            log.exception("task_failed", task=task)
                            await redis.delete(key)
        except Exception:
            log.exception("cron_error")
        await asyncio.sleep(20)


async def vuln_feeds() -> None:
    await feeds.refresh(state["db"])
    # A CVE that entered KEV tonight changes its urgency everywhere at once.
    log.info("ledger", **await vulns.ledger(state["db"]))


async def dt_sync() -> None:
    try:
        await dtrack.sync(state["db"])
    except Exception:
        # DT down: yesterday's trees stay, and the sources age until the stale alert says so.
        log.exception("dt_sync_failed")
        return
    # New findings and vectors: scored again in their project's environment, then written in the ledger the screens count from.
    log.info("environment", **await environment.refresh(state["db"]))
    log.info("ledger", **await vulns.ledger(state["db"]))


async def sync_projects() -> None:
    for slug in state["instances"]:
        await state["arq"].enqueue_job("run_sync", _queue_name=queue(slug), _job_id=f"sync:{slug}")


async def catch_up() -> None:
    """Every active project not already checked today, instance by instance on its own queue."""
    log.info("stuck_runs_failed", runs=await runs.fail_stuck(state["db"]))
    today = datetime.now(TZ).date()
    # Due before the day ends, not only at this hour: a project analysed yesterday afternoon would else wait for tomorrow's night.
    rows = await state["db"].fetch(
        "SELECT p.id, p.instance FROM projects p JOIN project_state s ON s.project_id = p.id"
        " WHERE p.enabled AND s.next_due_at < $1 ORDER BY s.next_due_at", datetime.combine(today + timedelta(days=1), time.min, tzinfo=TZ))
    for r in rows:
        await state["arq"].enqueue_job("analyse_project", r["id"], "nightly", _queue_name=queue(r["instance"]), _job_id=f"night:{r['id']}:{today}")
    log.info("catch_up_queued", projects=len(rows))


async def retry_nightly() -> None:
    """Tonight's failed analyses (a collector restarted, the database switched over) queued again an hour after they failed,
    up to PERISKOPE_NIGHTLY_TRIES attempts in all; past that the project stays failed and alerts() names it once."""
    db, tries, today = state["db"], int(env("NIGHTLY_TRIES", "3")), datetime.now(TZ).date()
    stuck = await runs.fail_stuck(db)
    queued = 0
    for r in await runs.nightly_failures(db, TZ):
        if r["failed"] < tries and r["last_failed"] < datetime.now(TZ) - NIGHTLY_RETRY_AFTER:
            # One job id per attempt: the collector skips a project already being analysed, never twice the same attempt.
            await state["arq"].enqueue_job("analyse_project", r["id"], "nightly", _queue_name=queue(r["instance"]),
                                           _job_id=f"night:{r['id']}:{today}:{r['failed']}")
            queued += 1
    if stuck or queued:
        log.info("nightly_retry", stuck_failed=stuck, queued=queued)


async def rollup_history() -> None:
    """Monthly points, purge of raw evidence and branch runs, partitions ahead, and the morning report."""
    db = state["db"]
    conf = await hot.load(db)
    await db.execute(
        "INSERT INTO history_monthly (project_id, month, score, coverage, by_dimension)"
        " SELECT project_id, date_trunc('month', now())::date, score, coverage, by_dimension FROM project_state WHERE last_run_id IS NOT NULL"
        " ON CONFLICT (project_id, month) DO UPDATE SET score = excluded.score, coverage = excluded.coverage, by_dimension = excluded.by_dimension")
    await db.execute("SELECT periskope_partitions(current_date, 7)")
    old = await db.fetch(
        "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent"
        " WHERE p.relname = 'run_evidence' AND c.relname < 'run_evidence_' || to_char(current_date - $1::int, 'YYYYMMDD')", conf.evidence_days)
    for r in old:
        await db.execute(f'DROP TABLE "{r["relname"]}"')
    await db.execute(
        "DELETE FROM runs r USING projects p WHERE p.id = r.project_id AND r.branch <> p.default_branch"
        " AND r.created_at < now() - make_interval(days => $1) AND NOT EXISTS (SELECT 1 FROM runs x WHERE x.reused_from = r.id)"
        " AND NOT EXISTS (SELECT 1 FROM fingerprints f WHERE f.run_id = r.id)", conf.branch_run_days)
    # The names of components no version that runs holds any more.
    await db.execute("DELETE FROM dt_components WHERE NOT EXISTS (SELECT 1 FROM (SELECT DISTINCT unnest(components) AS id FROM dt_parts) u WHERE u.id = dt_components.id)")
    report = await db.fetch(
        "SELECT status, count(*) AS n, count(reused_from) AS reused, coalesce(sum(gitlab_calls), 0) AS calls FROM runs"
        " WHERE created_at > now() - interval '1 day' GROUP BY status")
    log.info("daily_report", **{r["status"]: {"runs": r["n"], "reused": r["reused"], "gitlab_calls": r["calls"]} for r in report},
             dropped_partitions=len(old))


@app.get("/metrics/queue/{instance}")
async def queue_depth(instance: str) -> dict:
    """Depth of an instance's collector queue, read by KEDA to scale its collectors (in-cluster only, no data exposed)."""
    if instance not in state["instances"]:
        raise HTTPException(404)
    return {"depth": await state["arq"].zcard(queue(instance))}


@app.get("/health")
async def health() -> dict:
    await state["db"].fetchval("SELECT 1")
    await state["arq"].ping()
    return {"status": "ok"}


async def post(client: httpx.AsyncClient, url: str, kind: str, key: str | list[str], text: str, props: dict) -> None:
    """One alert, once (`key`: what it is about, one or several): recorded before it is sent, forgotten again if the webhook refuses it so the
    next pass retries."""
    keys = [key] if isinstance(key, str) else key
    if not await state["db"].fetch("INSERT INTO alerts_sent (kind, key) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING RETURNING 1", kind, keys):
        return
    try:
        resp = await client.post(url, json={"username": "Periskope", "text": text, "props": {"kind": kind, **props}})
        resp.raise_for_status()
        log.info("alert_sent", kind=kind, key=keys[0], count=len(keys))
    except httpx.HTTPError as e:
        await state["db"].execute("DELETE FROM alerts_sent WHERE kind = $1 AND key = ANY($2::text[])", kind, keys)
        log.warning("alert_failed", kind=kind, key=keys[0], count=len(keys), error=type(e).__name__)


async def post_cves(client: httpx.AsyncClient, url: str, kind: str, rows: list, say: Callable[[str, list], str], many: str, link: str) -> None:
    """One message per CVE, whatever the number of projects it touches: `say` gives its text for the projects not told yet. Past MANY CVEs
    at once, a single one: `many`, their number before it."""
    key = lambda r: f"{r['id']}:{r['key']}"
    told = {r["key"] for r in await state["db"].fetch("SELECT key FROM alerts_sent WHERE kind = $1 AND key = ANY($2::text[])", kind, [key(r) for r in rows])}
    by_cve: dict[str, list] = {}
    for r in rows:
        if key(r) not in told:
            by_cve.setdefault(r["key"], []).append(r)
    where = lambda rs: {"projects": [f"{r['instance']}:{r['path']}" for r in rs], **({"instance": rs[0]["instance"], "project": rs[0]["path"]} if len(rs) == 1 else {})}
    if len(by_cve) > MANY:
        every = [r for rs in by_cve.values() for r in rs]
        await post(client, url, kind, [key(r) for r in every], f"Periskope : {len(by_cve)} {many}{link and f' {link}'}", {"cves": list(by_cve), "response": "immediate"})
        return
    for cve, rs in by_cve.items():
        await post(client, url, kind, [key(r) for r in rs], say(cve, rs), {"cve": cve, "response": "immediate", **where(rs)})


def names(rows: list, say: Callable[[Any], str] = lambda r: r["path"]) -> str:
    """« a, b, c et 4 autres »."""
    return ", ".join(say(r) for r in rows[:NAMED]) + (f" et {len(rows) - NAMED} autre{'s' if len(rows) > NAMED + 1 else ''}" if len(rows) > NAMED else "")


def holder(r: Any) -> str:
    """Who is on a CVE, as its GitLab issue says."""
    return {"taken": f"pris par {' '.join('@' + a for a in r['assignees'] or [])}", "mr": "merge request en cours", "closed": "issue fermée, CVE toujours là",
            "unread": "issue ouverte"}.get(r["stage"], "personne dessus")


# The security referents CODEOWNERS names, as the last analysis of the project read them (repo.security_champion).
REFERENTS = ("(SELECT r.results->'repo.security_champion'->>'message' FROM runs r JOIN project_state ps ON ps.last_run_id = r.id"
             " WHERE ps.project_id = p.id)")


async def alerts() -> None:
    """Posted once each to the alert webhook (Mattermost reads `text`, other tools `props`): a score drop on a default branch,
    a CVE to fix « Immédiat » (new, or known for long and exploited since) and one past its deadline (each once per CVE and project, one
    message per CVE), a CVE source older than 2 days, tonight's analyses still failed after every retry (once per instance and night, not
    once per run), an instance token the source refuses (once, said again only after the token was accepted in between), and on Monday
    morning where the tenant stands."""
    url_file = secret("periskope-alerts") / "url"
    if not url_file.exists():
        return
    url = url_file.read_text().strip()
    db = state["db"]
    conf = await hot.load(db)
    base = env("PUBLIC_URL", "").rstrip("/")
    # Same check catalogue on both sides: an upgrade that adds or retires checks moves scores without anybody moving.
    drops = await db.fetch(
        "SELECT r.id, p.instance, p.path, r.score, prev.score AS before FROM runs r JOIN projects p ON p.id = r.project_id"
        " JOIN LATERAL (SELECT x.score FROM runs x WHERE x.project_id = r.project_id AND x.branch = r.branch AND x.status = 'succeeded'"
        " AND x.score IS NOT NULL AND x.created_at < r.created_at AND x.catalog_version = r.catalog_version ORDER BY x.created_at DESC LIMIT 1) prev ON true"
        " WHERE r.branch = p.default_branch AND r.status = 'succeeded' AND r.finished_at > now() - interval '1 day'"
        " AND r.score <= prev.score - $1 ORDER BY r.id", conf.alert_drop)
    # « Immédiat » for less than a week, detected since or known for long; past its deadline since less than a week: switching alerts on never
    # floods the channel with the old stock.
    urgent = (f"SELECT p.id, p.instance, p.path, l.key, l.deadline_at, {REFERENTS} AS owners, {tracking.STAGE} AS stage, i.assignees FROM {tracking.LINES}"
              " WHERE p.enabled AND l.closed_at IS NULL AND l.response = 'immediate' AND")
    critical = await db.fetch(f"{urgent} coalesce(l.response_at, l.opened_at) > now() - interval '7 days' ORDER BY l.deadline_at, p.path")
    late = await db.fetch(f"{urgent} l.deadline_at BETWEEN now() - interval '7 days' AND now() ORDER BY l.deadline_at, p.path")
    stale = [r for r in await db.fetch("SELECT name, completed_at FROM vuln_sources") if r["completed_at"] is None or r["completed_at"] < datetime.now(TZ) - STALE] \
        if dtrack.configured() or env("KEV_URL", "") or env("EPSS_URL", "") or env("CERTFR_URL", "") else []
    tries = int(env("NIGHTLY_TRIES", "3"))
    given_up: dict[str, list[str]] = {}
    for r in await runs.nightly_failures(db, TZ):
        if r["failed"] >= tries:
            given_up.setdefault(r["instance"], []).append(r["path"])
    tokens = await db.fetch("SELECT slug, token_state, sonar_token_state FROM gitlab_instances WHERE enabled ORDER BY slug")
    async with httpx.AsyncClient(timeout=10) as client:
        for r in tokens:
            for source, name, token_state in (("gitlab", "GitLab", r["token_state"]), ("sonar", "SonarQube", r["sonar_token_state"])):
                key = f"{r['slug']}:{source}"
                if token_state == "refused":
                    await post(client, url, "token_refused", key,
                               f"Periskope : le jeton {name} du workspace {r['slug']} est refusé ; ses synchronisations et analyses échouent.",
                               {"instance": r["slug"], "source": source})
                elif token_state == "ok":
                    # Accepted again: the next refusal is a new incident, alerted again.
                    await db.execute("DELETE FROM alerts_sent WHERE kind = 'token_refused' AND key = $1", key)
        for slug, paths in given_up.items():
            shown = ", ".join(paths[:10]) + (f" et {len(paths) - 10} autres" if len(paths) > 10 else "")
            await post(client, url, "nightly_failed", f"{slug}:{datetime.now(TZ).date()}",
                       f"Periskope : {len(paths)} analyse(s) de la nuit sur {slug} restent en échec après {tries} tentatives : {shown}.",
                       {"instance": slug, "projects": paths, "tries": tries})
        for r in drops:
            link = f" {base}/p/{r['instance']}/{r['path']}" if base else ""
            await post(client, url, "score_drop", str(r["id"]),
                       f"Periskope : le score de {r['path']} ({r['instance']}) est passé de {round(r['before'])} à {round(r['score'])}/100.{link}",
                       {"instance": r["instance"], "project": r["path"], "before": r["before"], "score": r["score"], "run": r["id"]})
        sheet = lambda cve: f" {base}/vulnerabilites/cve/{quote(cve, safe='')}" if base else ""
        on = lambda rs: f"sur {rs[0]['path']} ({rs[0]['instance']})" if len(rs) == 1 else f"dans {len(rs)} projets"

        def opened(cve: str, rs: list) -> str:
            owners = " ".join(sorted({o for r in rs for o in re.findall(r"@[\w.-]+", r["owners"] or "")})) or "aucun référent dans CODEOWNERS"
            due = f", à corriger avant le {rs[0]['deadline_at'].astimezone(TZ):%d/%m/%Y}" if rs[0]["deadline_at"] else ""
            return f"Periskope : {cve} (réponse Immédiat) est ouverte {on(rs)}{due}{f' : {names(rs)}' if len(rs) > 1 else ''}. Référent : {owners}.{sheet(cve)}"

        def overdue(cve: str, rs: list) -> str:
            who = f" : {names(rs, lambda r: f'{r['path']} ({holder(r)})')}" if len(rs) > 1 else f" depuis le {rs[0]['deadline_at'].astimezone(TZ):%d/%m/%Y}, {holder(rs[0])}"
            return f"Periskope : {cve} (réponse Immédiat) a dépassé son délai {on(rs)}{who}.{sheet(cve)}"
        board = f"{base}/vulnerabilites?vue=suivi" if base else ""
        await post_cves(client, url, "critical", critical, opened, "CVE passent en réponse Immédiat.", board)
        await post_cves(client, url, "late", late, overdue, "CVE en réponse Immédiat ont dépassé leur délai.", board)
        if (now := datetime.now(TZ)).weekday() == 0 and now.hour >= DIGEST_HOUR and (text := await digest(db)):
            await post(client, url, "digest", f"{now.isocalendar().year}-{now.isocalendar().week}", text + (f"\n{board}" if board else ""), {})
        for r in stale:
            # Once a day per source while it stays stale.
            since = f"depuis le {r['completed_at'].astimezone(TZ):%d/%m/%Y}" if r["completed_at"] else "jamais mise à jour"
            await post(client, url, "stale_source", f"{r['name']}:{datetime.now(TZ).date()}",
                       f"Periskope : la source de vulnérabilités {r['name']} n'est plus à jour ({since}) : les nouvelles CVE ne sont plus signalées.",
                       {"source": r["name"]})


async def digest(db: asyncpg.Pool) -> str | None:
    """Where the tenant stands on Monday morning, for who does not open Periskope every day; nothing while no CVE is followed."""
    teams = await tracking.figures(db, "p.enabled", [], "p.instance || ' · ' || split_part(p.namespace_path, '/', 1)")
    t = tracking.total(teams)
    if not t["open"] and not t["fixed"]:
        return None
    # A month of follow-up behind them, or the moves would be those of its beginning.
    begun = await tracking.since(db, "p.enabled", [])
    since = lambda now, before: f" ({now - before:+d} en 30 jours)" if begun and begun < datetime.now(TZ) - timedelta(days=30) else ""
    nobody = sum(t["stages"][s] for s in tracking.NOBODY)
    lines = [f"CVE ouvertes : {t['open']}{since(t['open'], t['open_before'])}, dont {t['immediate']} en réponse Immédiat. Une CVE compte une fois par projet touché.",
             f"Hors délai : {t['overdue']}{since(t['overdue'], t['overdue_before'])}" + (f", la plus ancienne depuis {(datetime.now(TZ) - t['oldest']).days} j." if t["oldest"] else "."),
             f"En 30 jours : corrigées {t['fixed']}, nouvelles {t['opened']}." + (f" Corrigées à temps sur 90 jours : {round(100 * t['on_time'] / t['due'])} %." if t["due"] else "")]
    if nobody:
        lines.append(f"Urgentes ou en retard, sans personne dessus : {nobody}.")
    if behind := sorted((x for x in teams if x["overdue"]), key=lambda x: -x["overdue"])[:3]:
        lines.append(f"Les plus en retard : {', '.join(f'{x['key']} ({x['overdue']})' for x in behind)}.")
    return "**Periskope, le point de la semaine**\n" + "\n".join(f"- {x}" for x in lines)


@app.get("/metrics", response_class=PlainTextResponse)
async def metrics() -> str:
    """The operating picture in Prometheus text format, read from the database and Valkey at each scrape."""
    db, arq = state["db"], state["arq"]
    out: list[str] = []

    def gauge(name: str, help_: str, samples: list[tuple[dict[str, str], float]]) -> None:
        out.extend([f"# HELP {name} {help_}", f"# TYPE {name} gauge"])
        for labels, value in samples:
            tags = ",".join(f'{k}="{v}"' for k, v in labels.items())
            out.append(f"{name}{{{tags}}} {value}" if tags else f"{name} {value}")

    now = datetime.now().timestamp()
    gauge("periskope_queue_depth", "Analyses waiting in each instance's queue",
          [({"instance": s}, await arq.zcard(queue(s))) for s in state["instances"]])
    hooks = [(s, await arq.get(f"webhook:last:{s}")) for s in state["instances"]]
    gauge("periskope_last_webhook_age_seconds", "Seconds since the last webhook of each instance (absent: none since Valkey started)",
          [({"instance": s}, now - int(v)) for s, v in hooks if v])
    runs_ = await db.fetch("SELECT status, trigger, count(*) AS n FROM runs WHERE created_at > now() - interval '1 hour' GROUP BY 1, 2")
    gauge("periskope_runs_last_hour", "Analyses created in the last hour, by status and trigger",
          [({"status": r["status"], "trigger": r["trigger"]}, r["n"]) for r in runs_])
    done = {r["status"]: r["n"] for r in await db.fetch(
        "SELECT status, count(*) AS n FROM runs WHERE finished_at > now() - interval '1 hour' AND status IN ('succeeded', 'failed') GROUP BY 1")}
    finished = done.get("succeeded", 0) + done.get("failed", 0)
    gauge("periskope_failed_ratio_last_hour", "Share of analyses finished in the last hour that failed", [({}, done.get("failed", 0) / finished if finished else 0)])
    reuse = await db.fetchrow("SELECT count(*) FILTER (WHERE reused_from IS NOT NULL) AS reused, count(*) AS n FROM runs"
                              " WHERE status = 'succeeded' AND finished_at > now() - interval '1 day'")
    gauge("periskope_reused_ratio_last_day", "Share of successful analyses of the last day that reused unchanged results",
          [({}, reuse["reused"] / reuse["n"] if reuse["n"] else 0)])
    overdue = await db.fetch(
        "SELECT p.instance, count(*) FILTER (WHERE s.next_due_at < date_trunc('day', now())) AS late, extract(epoch FROM now() - min(s.next_due_at)) AS oldest"
        " FROM projects p JOIN project_state s ON s.project_id = p.id WHERE p.enabled AND s.next_due_at <= now() GROUP BY 1")
    gauge("periskope_overdue_projects", "Projects due before today began and still not analysed (the nightly catch-up is late)",
          [({"instance": r["instance"]}, r["late"]) for r in overdue])
    tokens = await db.fetch("SELECT slug, token_state, sonar_token_state FROM gitlab_instances WHERE enabled")
    gauge("periskope_token_refused", "1 while the source refuses the instance's token (checked at the collector's start and each sync)",
          [({"instance": r["slug"], "source": source}, int(r[col] == "refused")) for r in tokens
           for source, col in (("gitlab", "token_state"), ("sonar", "sonar_token_state")) if r[col]])
    tries = int(env("NIGHTLY_TRIES", "3"))
    night = await runs.nightly_failures(db, TZ)
    gauge("periskope_nightly_failed_projects", "Projects whose analysis failed tonight: retrying (under the tries) or given up",
          [({"state": s}, sum((r["failed"] >= tries) == (s == "given_up") for r in night)) for s in ("retrying", "given_up")])
    gauge("periskope_overdue_oldest_seconds", "Age of the oldest passed next_due_at", [({"instance": r["instance"]}, float(r["oldest"] or 0)) for r in overdue])
    return "\n".join(out) + "\n"
