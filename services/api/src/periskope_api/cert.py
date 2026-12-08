"""The cyber cell's routes: environment profiles (described once, assigned to GitLab groups or projects), the context of a CVE in our
environment, the CERT's decisions on it (a team proposes, the CERT decides) and the queue of what the policy cannot settle alone.

No `from __future__ import annotations` here: FastAPI resolves the closure-local dependencies from real annotations."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from periskope_db import Viewer, decisions, environment
from periskope_db import settings as hot
from periskope_db.vulns import EXPLOITED, FINDINGS, KEV, RESPONSES, SEVERITY, rules
from pydantic import BaseModel, Field

# A profile untouched this long is flagged « à revoir »: infrastructure moves.
REVIEW_DAYS = 365
QUEUE_DAYS = 15
STATUS_FR = {"proposed": "proposée", "active": "en vigueur", "refused": "refusée", "lapsed": "levée", "expired": "expirée", "revoked": "retirée"}
RANK = ("critical", "high", "medium", "low", "info", "unknown")


class ProfileBody(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    exposure: Literal["internet", "internal", "isolated"]
    sso: bool
    data: Literal["sensitive", "internal", "public"]
    criticality: Literal["high", "medium", "low"]
    reason: str = Field(min_length=1, max_length=500)


class Assignment(BaseModel):
    instance: str = Field(max_length=64)
    path: str = Field(min_length=1, max_length=500)
    kind: Literal["group", "project"]
    # None: no profile of its own (inherits, or the prudent default).
    profile_id: int | None
    reason: str | None = Field(None, max_length=500)


class Preview(BaseModel):
    id: int | None = None
    values: ProfileBody | None = None
    assignment: Assignment | None = None


class DecisionBody(BaseModel):
    scope: Literal["org", "instance", "group", "project"]
    instance: str | None = Field(None, max_length=64)
    path: str | None = Field(None, max_length=500)
    direction: Literal["lower", "raise", "not_affected", "confirm"]
    response: Literal["immediate", "out_of_cycle", "scheduled", "deferred"] | None = None
    justifications: list[str] = Field(default_factory=list, max_length=10)
    protection: str | None = Field(None, max_length=1000)
    comment: str | None = Field(None, max_length=2000)
    days: int = Field(90, ge=1, le=365)


class Extend(BaseModel):
    days: int = Field(90, ge=1, le=365)


class Refuse(BaseModel):
    reason: str | None = Field(None, max_length=500)


def router(state: dict[str, Any], current, audit, scoped) -> APIRouter:
    async def cyber(me: Annotated[Viewer, Depends(current)]) -> Viewer:
        if not me.cyber:
            # Like the admin area: others are not even told it exists.
            raise HTTPException(404)
        return me

    Me = Annotated[Viewer, Depends(current)]
    Cyber = Annotated[Viewer, Depends(cyber)]
    r = APIRouter(prefix="/api/v1")

    async def rescore() -> None:
        await environment.refresh(state["db"])

    # ---- Environment profiles

    @r.get("/profiles")
    async def profiles(me: Cyber) -> dict:
        db = state["db"]
        _, assignments, default = await environment.load(db)
        usage: dict[int, int] = {}
        for p in await db.fetch("SELECT instance, path, namespace_path FROM projects WHERE enabled"):
            pid = environment.resolve((p["instance"], p["path"], p["namespace_path"]), assignments, default)
            usage[pid] = usage.get(pid, 0) + 1
        rows = await db.fetch("SELECT * FROM env_profiles ORDER BY is_default DESC, name")
        stale = datetime.now(UTC) - timedelta(days=REVIEW_DAYS)
        assigned = await db.fetch("SELECT instance, path, kind, profile_id, updated_by, updated_at FROM env_assignments ORDER BY instance, path")
        # Every group level that holds enabled projects: a profile can be set at any of them.
        groups = await db.fetch(
            "SELECT DISTINCT p.instance, array_to_string((string_to_array(p.namespace_path, '/'))[1:n], '/') AS path"
            " FROM projects p, generate_series(1, array_length(string_to_array(p.namespace_path, '/'), 1)) n WHERE p.enabled ORDER BY 1, 2")
        return {"profiles": [{**dict(x), "stale": x["reviewed_at"] < stale, "projects": usage.get(x["id"], 0),
                              "groups": sum(1 for a in assigned if a["profile_id"] == x["id"] and a["kind"] == "group")} for x in rows],
                "assignments": [dict(a) for a in assigned], "groups": [dict(g) for g in groups], "default": default}

    async def exists(instance: str, path: str, kind: str) -> bool:
        if kind == "project":
            return bool(await state["db"].fetchval("SELECT 1 FROM projects WHERE instance = $1 AND path = $2 AND enabled", instance, path))
        return bool(await state["db"].fetchval(
            "SELECT 1 FROM projects WHERE instance = $1 AND enabled AND (namespace_path = $2 OR left(namespace_path, length($2) + 1) = $2 || '/') LIMIT 1",
            instance, path))

    def values(body: ProfileBody) -> dict:
        return body.model_dump(exclude={"reason"})

    @r.post("/profiles", status_code=201)
    async def create_profile(body: ProfileBody, me: Cyber) -> dict:
        try:
            row = await state["db"].fetchrow(
                "INSERT INTO env_profiles (name, exposure, sso, data, criticality, reviewed_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING *",
                body.name.strip(), body.exposure, body.sso, body.data, body.criticality, me.username)
        except Exception as e:
            if "env_profiles_name_key" in str(e):
                raise HTTPException(409, "un profil porte déjà ce nom") from None
            raise
        await audit(me, "profile.create", f"profile:{row['id']}", after={**values(body), "reason": body.reason})
        return dict(row)

    @r.put("/profiles/{pid}")
    async def update_profile(pid: int, body: ProfileBody, me: Cyber, tasks: BackgroundTasks) -> dict:
        db = state["db"]
        before = await db.fetchrow("SELECT name, exposure, sso, data, criticality FROM env_profiles WHERE id = $1", pid)
        if before is None:
            raise HTTPException(404, "profil introuvable")
        try:
            row = await db.fetchrow(
                "UPDATE env_profiles SET name = $2, exposure = $3, sso = $4, data = $5, criticality = $6, reviewed_at = now(), reviewed_by = $7"
                " WHERE id = $1 RETURNING *", pid, body.name.strip(), body.exposure, body.sso, body.data, body.criticality, me.username)
        except Exception as e:
            if "env_profiles_name_key" in str(e):
                raise HTTPException(409, "un profil porte déjà ce nom") from None
            raise
        await audit(me, "profile.update", f"profile:{pid}", before=dict(before), after={**values(body), "reason": body.reason})
        tasks.add_task(rescore)
        return dict(row)

    @r.delete("/profiles/{pid}", status_code=204)
    async def delete_profile(pid: int, me: Cyber, tasks: BackgroundTasks) -> None:
        row = await state["db"].fetchrow("DELETE FROM env_profiles WHERE id = $1 AND NOT is_default RETURNING name", pid)
        if row is None:
            raise HTTPException(404, "profil introuvable ou profil par défaut")
        # Its groups and projects fall back to their parent's profile, else the prudent default (cascade).
        await audit(me, "profile.delete", f"profile:{pid}", before={"name": row["name"]})
        tasks.add_task(rescore)

    @r.get("/profiles/{pid}/history")
    async def profile_history(pid: int, me: Cyber) -> list[dict]:
        rows = await state["db"].fetch(
            "SELECT at, actor, action, before, after FROM audit_log WHERE target = $1 ORDER BY at DESC LIMIT 50", f"profile:{pid}")
        return [dict(x) for x in rows]

    @r.put("/profile-assignments")
    async def assign(body: Assignment, me: Cyber, tasks: BackgroundTasks) -> dict:
        db = state["db"]
        if not await exists(body.instance, body.path, body.kind):
            raise HTTPException(404, "groupe ou projet introuvable")
        before = await db.fetchval("SELECT profile_id FROM env_assignments WHERE instance = $1 AND path = $2", body.instance, body.path)
        if body.profile_id is None:
            await db.execute("DELETE FROM env_assignments WHERE instance = $1 AND path = $2", body.instance, body.path)
        else:
            if not await db.fetchval("SELECT 1 FROM env_profiles WHERE id = $1", body.profile_id):
                raise HTTPException(404, "profil introuvable")
            await db.execute(
                "INSERT INTO env_assignments (instance, path, kind, profile_id, updated_by) VALUES ($1, $2, $3, $4, $5)"
                " ON CONFLICT (instance, path) DO UPDATE SET kind = $3, profile_id = $4, updated_by = $5, updated_at = now()",
                body.instance, body.path, body.kind, body.profile_id, me.username)
        await audit(me, "profile.assign", f"{body.instance}:{body.path}", before={"profile_id": before},
                    after={"profile_id": body.profile_id, "reason": body.reason})
        tasks.add_task(rescore)
        return {"instance": body.instance, "path": body.path, "profile_id": body.profile_id}

    @r.post("/profiles/preview")
    async def preview(body: Preview, me: Cyber) -> dict:
        """Before saving: how many findings would see their environmental severity go down or up, and in how many projects."""
        changed = None
        if body.values is not None:
            if body.id is None:
                return {"lower": 0, "higher": 0, "projects": 0}
            v = body.values
            changed = {body.id: environment.Profile(body.id, v.name, v.exposure, v.sso, v.data, v.criticality)}
        assign = {(body.assignment.instance, body.assignment.path): body.assignment.profile_id} if body.assignment else None
        return await environment.simulate(state["db"], changed, assign)

    # ---- A CVE in context

    def visible_decision(me: Viewer) -> tuple[str, list]:
        """Decisions a viewer may read: organisation-wide and instance-wide ones, and those on a group or project holding a project they see."""
        where, params = scoped(me, None, None)
        return (f"(d.scope IN ('org', 'instance') OR EXISTS (SELECT 1 FROM projects p WHERE {where} AND p.instance = d.instance AND"
                f" (p.path = d.path OR p.namespace_path = d.path OR left(p.namespace_path, length(d.path) + 1) = d.path || '/')))"), params

    async def decisions_of(me: Viewer, key: str) -> list[dict]:
        cond, params = visible_decision(me)
        rows = await state["db"].fetch(
            f"SELECT d.* FROM cert_decisions d WHERE d.key = ${len(params) + 1} AND {cond} ORDER BY d.created_at DESC LIMIT 100", *params, key)
        return [dict(x) for x in rows]

    @r.get("/cves/{key}/context")
    async def context(key: str, me: Me) -> dict:
        """What is known of the CVE (KEV, CERT-FR, EPSS, each source's CVSS), each visible project with its environment, the policy's
        response and the one that holds after the CERT's decision, and the decisions taken."""
        if len(key) > 300:
            raise HTTPException(422, "clé trop longue")
        db = state["db"]
        where, params = scoped(me, None, None)
        params.append(key)
        n = f"${len(params)}"
        rl = await rules(db)
        projects = await db.fetch(
            f"SELECT p.instance, p.path, f->>'severity' AS severity, {SEVERITY} AS env_severity, ve.base_score, ve.env_score, ve.vector AS env_vector,"
            f" pr.name AS profile, {rl.priority} AS priority, {rl.policy} AS policy, {rl.response} AS response, cd.id AS decision,"
            f" coalesce((f->>'dev_only')::boolean, false) AS dev_only, exposed(f, p.topics) AS exposed, {KEV} AS kev,"
            f" {rl.start} + make_interval(hours => {rl.deadline}) AS deadline_at, f->'scores' AS scores, coalesce((f->>'contested')::boolean, false) AS contested"
            f" FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS} LEFT JOIN env_profiles pr ON pr.id = ve.profile_id"
            f" WHERE {where} AND f->>'key' = {n} ORDER BY array_position(ARRAY{list(RESPONSES)}, {rl.response}), p.instance, p.path LIMIT 500", *params)
        facts = await db.fetchrow(
            "SELECT k.date_added AS kev_added, k.ransomware, c.reference AS certfr, c.title AS certfr_title, c.published AS certfr_published,"
            " e.score AS epss, e.percentile, ep.score AS epss_peak, ep.above_since"
            " FROM (SELECT $1::text AS cve) x LEFT JOIN vuln_kev k ON k.cve = x.cve LEFT JOIN vuln_certfr c ON c.cve = x.cve"
            " LEFT JOIN vuln_epss e ON e.cve = x.cve LEFT JOIN vuln_epss_peak ep ON ep.cve = x.cve", key)
        sources: dict[str, dict] = {}
        for p in projects:
            for source, s in (p["scores"] or {}).items():
                if s["score"] >= sources.get(source, {}).get("score", -1):
                    sources[source] = {"source": source, **s}
        threshold = (await hot.load(db)).epss_high_pct / 100
        return {"key": key, "facts": {**dict(facts), "kev": facts["kev_added"] is not None or any(p["kev"] for p in projects), "threshold": threshold},
                "sources": sorted(sources.values(), key=lambda s: -s["score"]),
                "contested": any(p["contested"] for p in projects),
                "projects": [{k: v for k, v in dict(p).items() if k not in ("scores", "contested", "kev")} for p in projects],
                "decisions": await decisions_of(me, key), "can_decide": me.cyber,
                "can_propose": [f"{i}:{path}" for i, path in sorted(me.maintains)], "sla_hours": rl.hours}

    async def check_scope(body: DecisionBody) -> None:
        if body.scope == "org":
            if body.instance or body.path:
                raise HTTPException(422, "une décision pour toute l'organisation ne nomme ni instance ni chemin")
            return
        if not body.instance or not await state["db"].fetchval("SELECT 1 FROM gitlab_instances WHERE slug = $1 AND enabled", body.instance):
            raise HTTPException(404, "instance introuvable")
        if body.scope == "instance":
            if body.path:
                raise HTTPException(422, "une décision pour une instance ne nomme pas de chemin")
            return
        if not body.path or not await exists(body.instance, body.path, body.scope):
            raise HTTPException(404, "groupe ou projet introuvable")

    def check_reasons(body: DecisionBody) -> None:
        allowed = decisions.JUSTIFICATIONS[body.direction]
        if set(body.justifications) - allowed:
            raise HTTPException(422, f"raisons inconnues pour ce sens : {', '.join(sorted(set(body.justifications) - allowed))}")
        if body.direction != "confirm" and not body.justifications:
            raise HTTPException(422, "au moins une raison")
        if (body.direction in ("lower", "raise")) != (body.response is not None):
            raise HTTPException(422, "une baisse ou une hausse nomme la nouvelle réponse, et elle seule")
        if "protection" in body.justifications and not (body.protection or "").strip():
            raise HTTPException(422, "nommez la protection et qui la maintient")

    @r.post("/cves/{key}/decisions", status_code=201)
    async def decide(key: str, body: DecisionBody, me: Me) -> dict:
        """The CERT decides; a Maintainer of the group or project proposes for it, and the CERT accepts or refuses."""
        if len(key) > 300:
            raise HTTPException(422, "clé trop longue")
        if me.cyber:
            status = "active"
        elif body.scope in ("group", "project") and body.instance and body.path and me.can_maintain(body.instance, body.path):
            status = "proposed"
        else:
            # Before any lookup: a viewer outside the scope does not learn which groups and projects exist.
            raise HTTPException(403, "réservé à la cellule cyber ; un Maintainer peut proposer pour son groupe ou son projet")
        check_reasons(body)
        await check_scope(body)
        db = state["db"]
        snapshot = await decisions.facts(db, key)
        row = await db.fetchrow(
            "INSERT INTO cert_decisions (key, scope, instance, path, direction, response, justifications, protection, comment, status, snapshot,"
            " expires_at, proposed_by, decided_by, decided_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now() + make_interval(days => $12),"
            " $13, $14, $15) RETURNING *",
            key, body.scope, body.instance, body.path, body.direction, body.response, body.justifications, body.protection, body.comment, status,
            snapshot, body.days, None if me.cyber else me.username, me.username if me.cyber else None, datetime.now(UTC) if me.cyber else None)
        await audit(me, "decision.create" if me.cyber else "decision.propose", f"cve:{key}",
                    after={k: v for k, v in dict(row).items() if k in ("id", "scope", "instance", "path", "direction", "response", "justifications", "status")})
        return dict(row)

    async def decision(did: int, *statuses: str) -> dict:
        row = await state["db"].fetchrow("SELECT * FROM cert_decisions WHERE id = $1", did)
        if row is None:
            raise HTTPException(404, "décision introuvable")
        if row["status"] not in statuses:
            raise HTTPException(409, f"décision {STATUS_FR.get(row['status'], row['status'])}")
        return dict(row)

    @r.post("/decisions/{did}/accept")
    async def accept(did: int, me: Cyber) -> dict:
        d = await decision(did, "proposed")
        db = state["db"]
        # Decided now, on what is known now.
        row = await db.fetchrow(
            "UPDATE cert_decisions SET status = 'active', decided_by = $2, decided_at = now(), snapshot = $3,"
            " expires_at = now() + (expires_at - created_at) WHERE id = $1 AND status = 'proposed' RETURNING *", did, me.username, await decisions.facts(db, d["key"]))
        if row is None:
            raise HTTPException(409, "décision déjà traitée")
        await audit(me, "decision.accept", f"cve:{d['key']}", after={"id": did})
        return dict(row)

    @r.post("/decisions/{did}/refuse")
    async def refuse(did: int, body: Refuse, me: Cyber) -> dict:
        d = await decision(did, "proposed")
        row = await state["db"].fetchrow(
            "UPDATE cert_decisions SET status = 'refused', decided_by = $2, decided_at = now(), closed_at = now(), closed_reason = $3 WHERE id = $1 AND status = 'proposed' RETURNING *",
            did, me.username, body.reason or "refusée par la cellule cyber")
        if row is None:
            raise HTTPException(409, "décision déjà traitée")
        await audit(me, "decision.refuse", f"cve:{d['key']}", after={"id": did, "reason": body.reason})
        return dict(row)

    @r.post("/decisions/{did}/extend")
    async def extend(did: int, body: Extend, me: Cyber) -> dict:
        d = await decision(did, "active")
        row = await state["db"].fetchrow(
            "UPDATE cert_decisions SET expires_at = greatest(expires_at, now()) + make_interval(days => $2) WHERE id = $1 RETURNING *", did, body.days)
        await audit(me, "decision.extend", f"cve:{d['key']}", before={"expires_at": d["expires_at"].isoformat()}, after={"expires_at": row["expires_at"].isoformat()})
        return dict(row)

    @r.delete("/decisions/{did}", status_code=204)
    async def revoke(did: int, me: Me) -> None:
        if not me.cyber:
            own = await state["db"].fetchval("SELECT proposed_by FROM cert_decisions WHERE id = $1", did)
            if own != me.username:
                raise HTTPException(404, "décision introuvable")
        d = await decision(did, "active", "proposed")
        # The cyber cell ends any decision; a team withdraws its own proposal.
        if not (me.cyber or d["status"] == "proposed"):
            raise HTTPException(403, "réservé à la cellule cyber")
        await state["db"].execute(
            "UPDATE cert_decisions SET status = 'revoked', closed_at = now(), closed_reason = $2 WHERE id = $1", did, f"levée par {me.username}")
        await audit(me, "decision.revoke", f"cve:{d['key']}", after={"id": did})

    # ---- What the CERT has to settle

    @r.get("/cert/queue")
    async def queue(me: Cyber) -> dict:
        """New exploitations touching the park, team proposals, decisions lifted by a changed threat, decisions ending soon, contested scores."""
        db = state["db"]
        rl = await rules(db)
        since = datetime.now(UTC) - timedelta(days=QUEUE_DAYS)
        no_decision = ("NOT EXISTS (SELECT 1 FROM cert_decisions x WHERE x.key = f->>'key' AND x.status IN ('active', 'proposed')"
                       " AND x.created_at >= coalesce(least(k.date_added, cf.published)::timestamptz, '-infinity'))")
        per_key = (f"SELECT f->>'key' AS key, min(f->>'title') AS title, count(*) AS projects, count(*) FILTER (WHERE exposed(f, p.topics)) AS prod,"
                   f" min(array_position(ARRAY{list(RESPONSES)}, {rl.response})) AS rrank, max(k.date_added) AS kev_added, min(cf.reference) AS certfr,"
                   f" max(cf.published) AS certfr_published, bool_or(coalesce((f->>'contested')::boolean, false)) AS contested, (array_agg(f->'scores'))[1] AS scores"
                   f" FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS} WHERE p.enabled")
        threats = await db.fetch(
            f"{per_key} AND {EXPLOITED} AND (k.date_added >= $1 OR cf.published >= $1) AND {no_decision} GROUP BY 1 ORDER BY rrank, projects DESC LIMIT 200",
            since.date())
        contested = await db.fetch(
            f"{per_key} AND coalesce((f->>'contested')::boolean, false) AND NOT EXISTS (SELECT 1 FROM cert_decisions x WHERE x.key = f->>'key'"
            f" AND x.status IN ('active', 'proposed')) GROUP BY 1 ORDER BY rrank, projects DESC LIMIT 200")
        proposals = await db.fetch("SELECT * FROM cert_decisions WHERE status = 'proposed' ORDER BY created_at LIMIT 200")
        lapsed = await db.fetch(
            "SELECT d.* FROM cert_decisions d WHERE d.status = 'lapsed' AND d.closed_at >= $1 AND NOT EXISTS (SELECT 1 FROM cert_decisions x"
            " WHERE x.key = d.key AND x.status IN ('active', 'proposed') AND x.created_at > d.closed_at) ORDER BY d.closed_at DESC LIMIT 200",
            datetime.now(UTC) - timedelta(days=30))
        expiring = await db.fetch(
            "SELECT * FROM cert_decisions WHERE status = 'active' AND expires_at < now() + make_interval(days => $1) ORDER BY expires_at LIMIT 200", QUEUE_DAYS)
        resp = lambda x: {**{k: v for k, v in dict(x).items() if k not in ("rrank", "scores")}, "response": RESPONSES[x["rrank"] - 1],
                          "sources": x["scores"] or {}}
        out = {"threats": [resp(x) for x in threats], "proposals": [dict(x) for x in proposals], "lapsed": [dict(x) for x in lapsed],
               "expiring": [dict(x) for x in expiring], "contested": [resp(x) for x in contested]}
        return {**out, "counts": {k: len(v) for k, v in out.items()}, "total": sum(len(v) for v in out.values())}

    @r.get("/cert/summary")
    async def summary(me: Me) -> dict:
        """Decisions in force, by direction: shown to everyone in the report, and the queue's size to the CERT for its menu badge."""
        rows = await state["db"].fetch("SELECT direction, count(*) AS n FROM cert_decisions WHERE status = 'active' AND expires_at > now() GROUP BY 1")
        out: dict[str, Any] = {"active": {x["direction"]: x["n"] for x in rows}}
        if me.cyber:
            q = await queue(me)
            out["queue"] = q["total"]
        return out

    return r
