"""Administration routes: instances and their queues, hot settings, excluded projects, audit log. Admins only.

No `from __future__ import annotations` here: FastAPI resolves the closure-local dependencies from real annotations."""

import json
import re
import time
from datetime import datetime
from typing import Annotated, Any
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query
from periskope_core.settings import env, queue
from periskope_db import Viewer, vulns
from periskope_db import runs as runs_db
from periskope_db import settings as hot
from pydantic import BaseModel, Field

# Written by the scheduler (periskope_scheduler.tokens.KEY); « :asked » is an admin's request for a check now.
SOURCES = "scheduler:tokens"


def router(state: dict[str, Any], current, audit) -> APIRouter:
    async def admin(me: Annotated[Viewer, Depends(current)]) -> Viewer:
        if not me.admin:
            # Word for word a missing route's answer: the admin area's existence tells nothing to others.
            raise HTTPException(404)
        return me

    async def auditor(me: Annotated[Viewer, Depends(current)]) -> Viewer:
        # The audit log is also the auditor's (and the cyber cell's) to read.
        if not (me.admin or me.reads_all):
            raise HTTPException(404)
        return me

    Admin = Annotated[Viewer, Depends(admin)]
    Auditor = Annotated[Viewer, Depends(auditor)]
    r = APIRouter(prefix="/api/v1/admin")

    @r.get("/overview")
    async def overview(me: Admin) -> dict:
        db, arq = state["db"], state["arq"]
        instances = []
        for i in await db.fetch(
            "SELECT i.slug, i.name, i.url, i.enterprise, i.space_dormant, i.last_sync_at, i.sonar_url IS NOT NULL AS sonar,"
            " i.token_state, i.token_checked_at, i.sonar_token_state, i.sonar_token_checked_at,"
            " count(p.id) FILTER (WHERE p.enabled) AS tracked, count(p.id) FILTER (WHERE NOT p.enabled) AS excluded,"
            # Late: due before today began and still waiting at six, once the night's review should be over; due earlier today is just tonight's.
            " min(s.next_due_at) FILTER (WHERE p.enabled AND s.next_due_at < date_trunc('day', now() - interval '6 hours')) AS oldest_overdue"
            " FROM gitlab_instances i LEFT JOIN projects p ON p.instance = i.slug LEFT JOIN project_state s ON s.project_id = p.id"
            " WHERE i.enabled GROUP BY i.slug ORDER BY i.slug"):
            health = await arq.get(f"{queue(i['slug'])}:health-check")
            row = dict(i)
            # Accepted by the source, not merely mounted: checked by the collector at start and at each sync (never the token).
            tokens = {"token": {"state": row.pop("token_state") or "unknown", "checked_at": row.pop("token_checked_at")},
                      "sonar_token": {"state": row.pop("sonar_token_state") or "unknown", "checked_at": row.pop("sonar_token_checked_at")}
                      if row.pop("sonar") else None}
            instances.append({**row, **tokens, "queued": await arq.zcard(queue(i["slug"])), "collector": worker_health(health)})
        runs = await db.fetch(
            "SELECT status, trigger, count(*) AS n, count(reused_from) AS reused, coalesce(sum(gitlab_calls), 0) AS calls"
            " FROM runs WHERE created_at > now() - interval '24 hours' GROUP BY status, trigger ORDER BY status, trigger")
        active = await db.fetch(
            "SELECT r.id, r.branch, r.trigger, r.requested_by, r.status, r.created_at, r.started_at, p.instance, p.path"
            " FROM runs r JOIN projects p ON p.id = r.project_id WHERE r.status IN ('queued', 'running') ORDER BY r.id LIMIT 200")
        failures = await db.fetch(
            "SELECT error, count(*) AS n FROM runs WHERE status = 'failed' AND created_at > now() - interval '24 hours'"
            " GROUP BY error ORDER BY n DESC LIMIT 10")
        # Tonight's failed analyses: retried an hour after they failed while under PERISKOPE_NIGHTLY_TRIES, then given up.
        tries = int(env("NIGHTLY_TRIES", "3"))
        night = await runs_db.nightly_failures(db, ZoneInfo(env("TIMEZONE", "Europe/Paris")))
        # The scheduler's own keys (Dependency-Track) as it last tried them; its lock says whether it runs at all.
        sources = await arq.get(SOURCES)
        return {"instances": instances, "sources": json.loads(sources) if sources else None, "scheduler": bool(await arq.exists("scheduler:lock")),
                "runs_24h": [dict(x) for x in runs], "active": [dict(x) for x in active],
                "failures_24h": [dict(x) for x in failures],
                "nightly": {"tries": tries, "retrying": [f"{x['instance']}:{x['path']}" for x in night if x["failed"] < tries],
                            "given_up": [f"{x['instance']}:{x['path']}" for x in night if x["failed"] >= tries]}}

    @r.post("/instances/{instance}/sync", status_code=202)
    async def sync(instance: str, me: Admin) -> dict:
        if not await state["db"].fetchval("SELECT 1 FROM gitlab_instances WHERE slug = $1 AND enabled", instance):
            raise HTTPException(404, "instance inconnue")
        job = await state["arq"].enqueue_job("run_sync", _queue_name=queue(instance), _job_id=f"sync:{instance}")
        await audit(me, "instance.sync", instance)
        return {"queued": job is not None}

    @r.post("/instances/{instance}/tokens", status_code=202)
    async def check_tokens(instance: str, me: Admin) -> dict:
        """Ask the instance's collector to try its tokens now; the overview shows the answer once it has checked."""
        if not await state["db"].fetchval("SELECT 1 FROM gitlab_instances WHERE slug = $1 AND enabled", instance):
            raise HTTPException(404, "instance inconnue")
        job = await state["arq"].enqueue_job("check_tokens", _queue_name=queue(instance), _job_id=f"tokens:{instance}")
        await audit(me, "instance.tokens", instance)
        return {"queued": job is not None}

    @r.post("/sources/check", status_code=202)
    async def check_sources(me: Admin) -> dict:
        """Ask the scheduler to try its keys now: its next loop, within 20 s, takes the request."""
        await state["arq"].set(f"{SOURCES}:asked", 1, ex=300)
        await audit(me, "sources.check", "scheduler")
        return {"queued": True}

    @r.post("/instances/{instance}/analyse", status_code=202)
    async def analyse_all(instance: str, me: Admin) -> dict:
        """Every tracked project of the instance on its default branch, queued like the nightly review."""
        if not await state["db"].fetchval("SELECT 1 FROM gitlab_instances WHERE slug = $1 AND enabled", instance):
            raise HTTPException(404, "instance inconnue")
        ids = [x["id"] for x in await state["db"].fetch("SELECT id FROM projects WHERE instance = $1 AND enabled ORDER BY id", instance)]
        # A double click within the minute queues nothing more; a project already being analysed is skipped by the collector.
        minute = int(time.time() // 60)
        queued = 0
        for project_id in ids:
            # None: the same job is already queued (a second click within the minute).
            if await state["arq"].enqueue_job("analyse_project", project_id, "user", me.username, _queue_name=queue(instance),
                                              _job_id=f"all:{project_id}:{minute}"):
                queued += 1
        if queued:
            await audit(me, "instance.analyse", instance, after={"projects": queued})
        return {"queued": queued, "projects": len(ids)}

    @r.get("/settings")
    async def get_settings(me: Admin) -> dict:
        rows = await state["db"].fetch("SELECT key, updated_by, updated_at FROM settings")
        return {"values": (await hot.load(state["db"])).model_dump(), "changed": {x["key"]: dict(x) for x in rows}}

    class SettingsPatch(BaseModel):
        sync_at: str | None = None
        catch_up_at: str | None = None
        rollup_at: str | None = None
        feeds_at: str | None = None
        epss_high_pct: int | None = Field(None, ge=1, le=100)
        on_demand_per_hour: int | None = Field(None, ge=1, le=1000)
        evidence_days: int | None = Field(None, ge=1, le=90)
        branch_run_days: int | None = Field(None, ge=1, le=365)
        alert_drop: int | None = Field(None, ge=1, le=100)
        sla_immediate_days: int | None = Field(None, ge=1, le=90)
        sla_out_of_cycle_days: int | None = Field(None, ge=1, le=365)
        sla_scheduled_days: int | None = Field(None, ge=1, le=730)
        exception_days: int | None = Field(None, ge=1, le=365)

    @r.put("/settings")
    async def put_settings(body: SettingsPatch, me: Admin) -> dict:
        changes = body.model_dump(exclude_none=True)
        before = (await hot.load(state["db"])).model_dump()
        try:
            after = await hot.save(state["db"], changes, me.username)
        except ValueError as e:
            raise HTTPException(422, str(e)) from None
        await audit(me, "settings.update", "settings", before={k: before[k] for k in changes}, after=changes)
        # A new deadline or threshold shows in the lists at once: they count the ledger's lines.
        if any(k.startswith(("sla_", "epss_")) for k in changes):
            await vulns.ledger(state["db"])
        return after.model_dump()

    @r.get("/projects/excluded")
    async def excluded(me: Admin, instance: str | None = None, cursor: int | None = None, limit: int = Query(100, ge=1, le=500)) -> dict:
        rows = await state["db"].fetch(
            "SELECT id, instance, path, namespace_kind, excluded_reason, archived, default_branch FROM projects"
            " WHERE NOT enabled AND ($1::text IS NULL OR instance = $1) AND ($2::bigint IS NULL OR id > $2) ORDER BY id LIMIT $3",
            instance, cursor, limit + 1)
        items = [dict(x) for x in rows[:limit]]
        return {"items": items, "next_cursor": items[-1]["id"] if len(rows) > limit else None}

    @r.get("/audit")
    async def audit_log(me: Auditor, actor: str | None = None, action: str | None = None, before: datetime | None = None,
                        before_target: str | None = Query(None, max_length=2000), limit: int = Query(50, ge=1, le=200)) -> dict:
        # Keyset on (at, target): one bulk scope decision writes hundreds of rows at the same instant, none may fall between two pages.
        rows = await state["db"].fetch(
            "SELECT at, actor, action, target, before, after FROM audit_log WHERE ($1::text IS NULL OR actor = $1)"
            " AND ($2::text IS NULL OR action LIKE $2 || '%') AND ($3::timestamptz IS NULL OR at < $3 OR (at = $3 AND target < $5))"
            " ORDER BY at DESC, target DESC LIMIT $4",
            actor, action, before, limit + 1, before_target)
        items = [dict(x) for x in rows[:limit]]
        last = items[-1] if len(rows) > limit else None
        return {"items": items, "next_before": last and last["at"], "next_target": last and last["target"]}

    return r


def worker_health(raw: bytes | None) -> dict | None:
    """ARQ's health line ("… j_complete=5 j_failed=0 j_ongoing=1 queued=0"), expired when no collector is alive."""
    if raw is None:
        return None
    text = raw.decode()
    return {"line": text, **{k: int(v) for k, v in re.findall(r"(j_complete|j_failed|j_retried|j_ongoing|queued)=(\d+)", text)}}
