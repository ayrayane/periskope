"""The cyber cell's routes: environment profiles (described once, assigned to GitLab groups or projects), the context of a CVE in our
environment, the cell's decisions on it (a team proposes, the cell decides) and the queue of what the policy cannot settle alone.
The auditor reads all of it and changes nothing.

No `from __future__ import annotations` here: FastAPI resolves the closure-local dependencies from real annotations."""

from datetime import UTC, date, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Path
from periskope_core.settings import env
from periskope_db import Viewer, decisions, environment, vulns
from periskope_db import settings as hot
from periskope_db.vulns import EPSS, EXPLOITED, EXPOSED, FINDINGS, KEV, RESPONSES, SEVERITY, applies, rules
from pydantic import BaseModel, Field, StringConstraints, model_validator

# A profile untouched this long is flagged « à revoir »: infrastructure moves.
REVIEW_DAYS = 365
QUEUE_DAYS = 15
STATUS_FR = {"proposed": "proposée", "active": "en vigueur", "refused": "refusée", "lapsed": "levée", "expired": "expirée", "revoked": "retirée"}
# A row id: past bigint, the database would fail (500) rather than find nothing.
Id = Annotated[int, Path(ge=1, le=2**62)]
RESPONSE_FR = {"immediate": "Immédiat", "out_of_cycle": "Hors cycle", "scheduled": "Planifié", "deferred": "Différé"}
RANK = ("critical", "high", "medium", "low", "info", "unknown")


class ProfileBody(BaseModel):
    # Trimmed before it is measured: « ␣␣␣ » is no name.
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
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
    profile_id: int | None = Field(gt=0, le=2**63 - 1)
    reason: str | None = Field(None, max_length=500)


class Preview(BaseModel):
    """Either an edited profile (`id` and `values`) or an assignment, never both, never neither."""
    id: int | None = Field(None, gt=0, le=2**63 - 1)
    values: ProfileBody | None = None
    assignment: Assignment | None = None

    @model_validator(mode="after")
    def one_change(self) -> "Preview":
        if (self.id is None) != (self.values is None) or (self.values is None) == (self.assignment is None):
            raise ValueError("attendu : {id, values} ou {assignment}")
        return self


class DecisionBody(BaseModel):
    scope: Literal["org", "instance", "group", "project"]
    instance: str | None = Field(None, max_length=64)
    path: str | None = Field(None, max_length=500)
    direction: Literal["lower", "raise", "not_affected", "confirm", "source"]
    # With « source »: the database whose vector is retained (NVD, GITHUB, OSV…).
    source: str | None = Field(None, max_length=40)
    response: Literal["immediate", "out_of_cycle", "scheduled", "deferred"] | None = None
    justifications: list[str] = Field(default_factory=list, max_length=10)
    protection: str | None = Field(None, max_length=1000)
    comment: str | None = Field(None, max_length=2000)
    days: int = Field(90, ge=1, le=365)


class Extend(BaseModel):
    days: int = Field(90, ge=1, le=365)


class Refuse(BaseModel):
    # Read by the team that proposed: a refusal always says why.
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]


def router(state: dict[str, Any], current, audit, scoped) -> APIRouter:
    async def cyber(me: Annotated[Viewer, Depends(current)]) -> Viewer:
        if not me.cyber:
            # Like the admin area: others are not even told it exists.
            raise HTTPException(404)
        return me

    async def reader(me: Annotated[Viewer, Depends(current)]) -> Viewer:
        # The auditor reads the queue and the profiles to audit the cell, without any action.
        if not (me.cyber or me.reads_all):
            raise HTTPException(404)
        return me

    Me = Annotated[Viewer, Depends(current)]
    Cyber = Annotated[Viewer, Depends(cyber)]
    Reader = Annotated[Viewer, Depends(reader)]
    r = APIRouter(prefix="/api/v1")

    async def rescore() -> None:
        """Environmental scores, then the ledger's deadlines: the CVE sheet's history follows a decision or a profile at once."""
        await environment.refresh(state["db"])
        await vulns.ledger(state["db"])

    # ---- Environment profiles

    @r.get("/profiles")
    async def profiles(me: Reader) -> dict:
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

    async def name_taken(name: str, pid: int | None = None) -> None:
        if await state["db"].fetchval("SELECT 1 FROM env_profiles WHERE lower(name) = lower($1) AND id IS DISTINCT FROM $2", name, pid):
            raise HTTPException(409, "un profil porte déjà ce nom")

    def values(body: ProfileBody) -> dict:
        return body.model_dump(exclude={"reason"})

    @r.post("/profiles", status_code=201)
    async def create_profile(body: ProfileBody, me: Cyber) -> dict:
        await name_taken(body.name)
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
    async def update_profile(pid: Id, body: ProfileBody, me: Cyber, tasks: BackgroundTasks) -> dict:
        db = state["db"]
        before = await db.fetchrow("SELECT name, exposure, sso, data, criticality FROM env_profiles WHERE id = $1", pid)
        if before is None:
            raise HTTPException(404, "profil introuvable")
        await name_taken(body.name, pid)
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
    async def delete_profile(pid: Id, me: Cyber, tasks: BackgroundTasks) -> None:
        db = state["db"]
        default = await db.fetchval("SELECT is_default FROM env_profiles WHERE id = $1", pid)
        if default is None:
            raise HTTPException(404, "profil introuvable")
        if default:
            raise HTTPException(409, "le profil par défaut ne se supprime pas : c'est celui de tout ce qui n'a pas de profil")
        # Its groups and projects fall back to their parent's profile, else the prudent default (cascade): the audit keeps which.
        lost = [f"{a['instance']}:{a['path']}" for a in await db.fetch("SELECT instance, path FROM env_assignments WHERE profile_id = $1 ORDER BY 1, 2", pid)]
        row = await db.fetchrow("DELETE FROM env_profiles WHERE id = $1 AND NOT is_default RETURNING name", pid)
        if row is None:
            raise HTTPException(404, "profil introuvable")
        await audit(me, "profile.delete", f"profile:{pid}", before={"name": row["name"], "assignments": lost})
        tasks.add_task(rescore)

    @r.get("/profiles/{pid}/history")
    async def profile_history(pid: Id, me: Reader) -> list[dict]:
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
        target = body.id or (body.assignment.profile_id if body.assignment else None)
        # A profile deleted since the page was opened: say so, the interface then applies nothing.
        if target is not None and not await state["db"].fetchval("SELECT EXISTS (SELECT 1 FROM env_profiles WHERE id = $1)", target):
            raise HTTPException(404, "profil introuvable")
        changed = None
        if body.values is not None:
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
        response and the one that holds after the cyber cell's decision, and the decisions taken."""
        if len(key) > 300:
            raise HTTPException(422, "clé trop longue")
        db = state["db"]
        where, params = scoped(me, None, None)
        reads_all = me.cyber or me.reads_all
        params.append(key)
        n = f"${len(params)}"
        rl = await rules(db)
        projects = await db.fetch(
            f"SELECT p.instance, p.path, f->>'severity' AS severity, {SEVERITY} AS env_severity, ve.base_score, ve.env_score, ve.vector AS env_vector,"
            f" pr.name AS profile, {rl.policy} AS policy, {rl.response} AS response, cd.id AS decision,"
            f" coalesce((f->>'dev_only')::boolean, false) AS dev_only, exposed(f, p.topics) AS exposed, {KEV} AS kev,"
            f" {rl.start} + make_interval(hours => {rl.deadline}) AS deadline_at, f->'scores' AS scores, coalesce((f->>'contested')::boolean, false) AS contested,"
            f" {EPSS} AS epss_seen"
            f" FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS} LEFT JOIN env_profiles pr ON pr.id = ve.profile_id"
            f" WHERE {where} AND f->>'key' = {n} ORDER BY array_position(ARRAY{list(RESPONSES)}, {rl.response}), p.instance, p.path LIMIT 500", *params)
        facts = await db.fetchrow(
            "SELECT k.date_added AS kev_added, k.ransomware, c.reference AS certfr, c.title AS certfr_title, c.published AS certfr_published,"
            " e.score AS epss, e.percentile, ep.score AS epss_peak, ep.above_since"
            " FROM (SELECT $1::text AS cve) x LEFT JOIN vuln_kev k ON k.cve = x.cve LEFT JOIN vuln_certfr c ON c.cve = x.cve"
            " LEFT JOIN vuln_epss e ON e.cve = x.cve LEFT JOIN vuln_epss_peak ep ON ep.cve = x.cve", key)
        if not projects and not reads_all:
            # In none of the viewer's projects: like any CVE they cannot see, not even its public facts are confirmed here.
            raise HTTPException(404, "CVE introuvable dans votre périmètre")
        facts = dict(facts)
        # -infinity: above the threshold since before Periskope first saw it.
        if facts["above_since"] in (date.min, date.max):
            facts["above_since"] = None
        # Without Periskope's feeds, EPSS as Dependency-Track gave it, as in the vulnerability list.
        if facts["epss"] is None and facts["epss_peak"] is None:
            facts["epss"] = max((p["epss_seen"] for p in projects if p["epss_seen"] is not None), default=None)
        sources: dict[str, dict] = {}
        for p in projects:
            for source, s in (p["scores"] or {}).items():
                if s["score"] >= sources.get(source, {}).get("score", -1):
                    sources[source] = {"source": source, **s}
        threshold = (await hot.load(db)).epss_high_pct / 100
        return {"key": key, "facts": {**facts, "kev": facts["kev_added"] is not None or any(p["kev"] for p in projects), "threshold": threshold,
                                      # Feeds read or not: « no CERT-FR alert » is only true of a feed someone configured.
                                      "kev_read": bool(env("KEV_URL", "")), "certfr_read": bool(env("CERTFR_URL", ""))},
                "sources": sorted(sources.values(), key=lambda s: -s["score"]),
                "contested": any(p["contested"] for p in projects),
                "projects": [{k: v for k, v in dict(p).items() if k not in ("scores", "contested", "kev", "epss_seen")} for p in projects],
                "decisions": await decisions_of(me, key), "can_decide": me.cyber, "me": me.username,
                "can_propose": [f"{i}:{path}" for i, path in sorted(me.maintains)], "sla_hours": rl.hours}

    async def check_scope(body: DecisionBody) -> None:
        if body.scope == "org":
            if body.instance or body.path:
                raise HTTPException(422, "une décision pour tout le tenant ne nomme ni workspace ni chemin")
            return
        if not body.instance or not await state["db"].fetchval("SELECT 1 FROM gitlab_instances WHERE slug = $1 AND enabled", body.instance):
            raise HTTPException(404, "instance introuvable")
        if body.scope == "instance":
            if body.path:
                raise HTTPException(422, "une décision pour un workspace ne nomme pas de chemin")
            return
        if not body.path or not await exists(body.instance, body.path, body.scope):
            raise HTTPException(404, "groupe ou projet introuvable")

    def check_reasons(body: DecisionBody) -> None:
        allowed = decisions.JUSTIFICATIONS[body.direction]
        if set(body.justifications) - allowed:
            raise HTTPException(422, f"raisons inconnues pour ce sens : {', '.join(sorted(set(body.justifications) - allowed))}")
        if body.direction not in ("confirm", "source") and not body.justifications:
            raise HTTPException(422, "au moins une raison")
        if (body.direction == "source") != bool(body.source):
            raise HTTPException(422, "« retenir une source » nomme la source, et lui seul")
        if body.direction == "source" and not (body.comment or "").strip():
            raise HTTPException(422, "dites pourquoi cette source a raison (commentaire)")
        if (body.direction in ("lower", "raise")) != (body.response is not None):
            raise HTTPException(422, "une baisse ou une hausse nomme la nouvelle réponse, et elle seule")
        if "protection" in body.justifications and not (body.protection or "").strip():
            raise HTTPException(422, "nommez la protection et qui la maintient")

    def scope_sql(body: DecisionBody, start: int) -> tuple[str, list]:
        """Projects p the decision's scope covers."""
        if body.scope == "org":
            return "true", []
        if body.scope == "instance":
            return f"p.instance = ${start}", [body.instance]
        if body.scope == "project":
            return f"p.instance = ${start} AND p.path = ${start + 1}", [body.instance, body.path]
        return (f"p.instance = ${start} AND (p.namespace_path = ${start + 1} OR left(p.namespace_path, length(${start + 1}) + 1) = ${start + 1} || '/')",
                [body.instance, body.path])

    async def check_target(key: str, body: DecisionBody) -> None:
        """The CVE is open in at least one project of the scope, and the decision moves its response the way it says."""
        rl = await rules(state["db"])
        cond, params = scope_sql(body, 2)
        found = await state["db"].fetch(
            f"SELECT {rl.policy} AS policy, f->'scores' AS scores, coalesce((f->>'contested')::boolean, false) AS contested,"
            f" {EXPLOITED} AND {EXPOSED} AS floored FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS}"
            f" WHERE p.enabled AND f->>'key' = $1 AND {cond} LIMIT 1000", key, *params)
        if not found:
            raise HTTPException(404, "cette CVE n'est ouverte dans aucun projet de cette portée")
        ranks = [RESPONSES.index(x["policy"]) for x in found]
        if body.direction == "lower" and RESPONSES.index(body.response) <= min(ranks):
            raise HTTPException(422, f"« baisser » vise une réponse moins urgente que celle de la politique ({RESPONSE_FR[RESPONSES[min(ranks)]]})")
        if body.direction == "raise" and RESPONSES.index(body.response) >= max(ranks):
            raise HTTPException(422, f"« monter » vise une réponse plus urgente que celle de la politique ({RESPONSE_FR[RESPONSES[max(ranks)]]})")
        # The floor: exploited (KEV, CERT-FR) and running in prod never goes below « out of cycle »; « not concerned » says why it may.
        if body.direction == "lower" and RESPONSES.index(body.response) > RESPONSES.index("out_of_cycle") and any(x["floored"] for x in found):
            raise HTTPException(422, "plancher : exploitée et en prod, elle ne descend pas sous Hors cycle ; « non concerné » l'écarte avec sa justification")
        if body.direction == "source":
            if not any(x["contested"] for x in found):
                raise HTTPException(422, "les sources ne s'écartent pas sur cette CVE dans cette portée : rien à trancher")
            if not any(body.source in (x["scores"] or {}) for x in found):
                raise HTTPException(422, f"aucune source « {body.source} » ne note cette CVE dans cette portée")

    async def lock(conn, key: str) -> None:
        """One decision at a time on a CVE: two at once on the same scope would both stay in force."""
        await conn.execute("SELECT pg_advisory_xact_lock(4713, hashtext($1))", key)

    async def supersede(conn, d: dict) -> None:
        """A decision now in force replaces the one in force on the same CVE and scope: one decision per scope."""
        await conn.execute(
            "UPDATE cert_decisions SET status = 'revoked', closed_at = now(), closed_reason = 'remplacée par la décision n° ' || $1"
            " WHERE key = $2 AND scope = $3 AND instance IS NOT DISTINCT FROM $4 AND path IS NOT DISTINCT FROM $5 AND status = 'active' AND id <> $1"
            " AND (direction = 'source') = ($6 = 'source')", d["id"], d["key"], d["scope"], d["instance"], d["path"], d["direction"])

    @r.post("/cves/{key}/decisions", status_code=201)
    async def decide(key: str, body: DecisionBody, me: Me, tasks: BackgroundTasks) -> dict:
        """The cyber cell decides; a Maintainer of the group or project proposes for it, and the cell accepts or refuses."""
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
        await check_target(key, body)
        db = state["db"]
        snapshot = await decisions.facts(db, key)
        async with db.acquire() as conn, conn.transaction():
            await lock(conn, key)
            row = await conn.fetchrow(
                "INSERT INTO cert_decisions (key, scope, instance, path, direction, response, justifications, protection, comment, status, snapshot,"
                " expires_at, proposed_by, decided_by, decided_at, source) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,"
                " now() + make_interval(days => $12), $13, $14, $15, $16) RETURNING *",
                key, body.scope, body.instance, body.path, body.direction, body.response, sorted(set(body.justifications)), body.protection,
                body.comment, status, snapshot, body.days, None if me.cyber else me.username, me.username if me.cyber else None,
                datetime.now(UTC) if me.cyber else None, body.source)
            if status == "active":
                await supersede(conn, dict(row))
        if status == "active":
            tasks.add_task(rescore)
        await audit(me, "decision.create" if me.cyber else "decision.propose", f"cve:{key}",
                    after={k: v for k, v in dict(row).items() if k in ("id", "scope", "instance", "path", "direction", "response", "justifications", "status", "source")})
        return dict(row)

    async def decision(did: int, *statuses: str) -> dict:
        row = await state["db"].fetchrow("SELECT * FROM cert_decisions WHERE id = $1", did)
        if row is None:
            raise HTTPException(404, "décision introuvable")
        if row["status"] not in statuses:
            raise HTTPException(409, f"décision {STATUS_FR.get(row['status'], row['status'])}")
        return dict(row)

    @r.post("/decisions/{did}/accept")
    async def accept(did: Id, me: Cyber, tasks: BackgroundTasks) -> dict:
        d = await decision(did, "proposed")
        db = state["db"]
        # Proposed earlier: the threat may have changed since (an alert, a fix). Judged again as if decided now.
        try:
            await check_target(d["key"], DecisionBody(**{k: d[k] for k in ("scope", "instance", "path", "direction", "response", "justifications", "source")}))
        except HTTPException as e:
            raise HTTPException(409, f"la situation a changé depuis la proposition : {e.detail}") from None
        facts = await decisions.facts(db, d["key"])
        # Decided now, on what is known now.
        async with db.acquire() as conn, conn.transaction():
            await lock(conn, d["key"])
            row = await conn.fetchrow(
            "UPDATE cert_decisions SET status = 'active', decided_by = $2, decided_at = now(), snapshot = $3,"
                " expires_at = now() + (expires_at - created_at) WHERE id = $1 AND status = 'proposed' RETURNING *", did, me.username, facts)
            if row is None:
                raise HTTPException(409, "décision déjà traitée")
            await supersede(conn, dict(row))
        tasks.add_task(rescore)
        await audit(me, "decision.accept", f"cve:{d['key']}", after={"id": did})
        return dict(row)

    @r.post("/decisions/{did}/refuse")
    async def refuse(did: Id, body: Refuse, me: Cyber) -> dict:
        d = await decision(did, "proposed")
        row = await state["db"].fetchrow(
            "UPDATE cert_decisions SET status = 'refused', decided_by = $2, decided_at = now(), closed_at = now(), closed_reason = $3 WHERE id = $1 AND status = 'proposed' RETURNING *",
            did, me.username, body.reason)
        if row is None:
            raise HTTPException(409, "décision déjà traitée")
        await audit(me, "decision.refuse", f"cve:{d['key']}", after={"id": did, "reason": body.reason})
        return dict(row)

    @r.post("/decisions/{did}/extend")
    async def extend(did: Id, body: Extend, me: Cyber) -> dict:
        d = await decision(did, "active")
        row = await state["db"].fetchrow(
            "UPDATE cert_decisions SET expires_at = expires_at + make_interval(days => $2) WHERE id = $1 AND status = 'active' AND expires_at > now() RETURNING *",
            did, body.days)
        if row is None:
            # Past its end it no longer holds: a new decision is taken on what is known now, not an old one revived.
            raise HTTPException(409, "décision déjà traitée ou arrivée à échéance : prenez-en une nouvelle")
        await audit(me, "decision.extend", f"cve:{d['key']}", before={"expires_at": d["expires_at"].isoformat()}, after={"expires_at": row["expires_at"].isoformat()})
        return dict(row)

    @r.delete("/decisions/{did}", status_code=204)
    async def revoke(did: Id, me: Me, tasks: BackgroundTasks) -> None:
        if not me.cyber:
            own = await state["db"].fetchval("SELECT proposed_by FROM cert_decisions WHERE id = $1", did)
            if own != me.username:
                raise HTTPException(404, "décision introuvable")
        d = await decision(did, "active", "proposed")
        # The cyber cell ends any decision; a team withdraws its own proposal.
        if not (me.cyber or d["status"] == "proposed"):
            raise HTTPException(403, "réservé à la cellule cyber")
        done = await state["db"].fetchval(
            "UPDATE cert_decisions SET status = 'revoked', closed_at = now(), closed_reason = $2 WHERE id = $1 AND status IN ('active', 'proposed')"
            " RETURNING id", did, f"retirée par {me.username}")
        if done is None:
            raise HTTPException(409, "décision déjà traitée")
        await audit(me, "decision.revoke", f"cve:{d['key']}", after={"id": did})
        if d["status"] == "active":
            tasks.add_task(rescore)

    # ---- What the cyber cell has to settle

    @r.get("/cert/queue")
    async def queue(me: Reader) -> dict:
        """New exploitations touching the park, team proposals, decisions lifted by a changed threat, decisions ending soon, contested scores."""
        db = state["db"]
        rl = await rules(db)
        since = datetime.now(UTC) - timedelta(days=QUEUE_DAYS)
        # Per project: a finding leaves the queue only where a decision (or a proposal) covers its project, taken after the exploitation.
        # Still holding: proposed, or in force and not past its end (before the scheduler records it).
        holds = "(x.status = 'proposed' OR (x.status = 'active' AND x.expires_at > now()))"
        # A retained source does not answer an exploitation: only a decision on the response does.
        no_decision = (f"NOT EXISTS (SELECT 1 FROM cert_decisions x WHERE x.key = f->>'key' AND {holds} AND x.direction <> 'source' AND {applies('x')}"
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
            f" AND {holds} AND {applies('x')}) GROUP BY 1 ORDER BY rrank, projects DESC LIMIT 200")
        proposals = await db.fetch("SELECT * FROM cert_decisions WHERE status = 'proposed' ORDER BY created_at LIMIT 200")
        # Lifted by a changed threat or run out, until a new decision on the same scope.
        # Lifted by a changed threat or run out (recorded, or past its end before the scheduler records it): the latest decision taken on
        # that CVE and scope only. A later one, whatever became of it, makes it history; a refused proposal does not.
        lapsed = await db.fetch(
            "SELECT d.* FROM cert_decisions d WHERE (d.status IN ('lapsed', 'expired') OR (d.status = 'active' AND d.expires_at <= now()))"
            " AND coalesce(d.closed_at, d.expires_at) >= $1 AND NOT EXISTS (SELECT 1 FROM cert_decisions x"
            " WHERE x.key = d.key AND x.scope = d.scope AND x.instance IS NOT DISTINCT FROM d.instance AND x.path IS NOT DISTINCT FROM d.path"
            " AND x.id <> d.id AND x.status <> 'refused' AND x.created_at > d.created_at) ORDER BY coalesce(d.closed_at, d.expires_at) DESC LIMIT 200",
            datetime.now(UTC) - timedelta(days=30))
        expiring = await db.fetch(
            "SELECT * FROM cert_decisions WHERE status = 'active' AND expires_at > now() AND expires_at < now() + make_interval(days => $1)"
            " ORDER BY expires_at LIMIT 200", QUEUE_DAYS)
        resp = lambda x: {**{k: v for k, v in dict(x).items() if k not in ("rrank", "scores")}, "response": RESPONSES[x["rrank"] - 1],
                          "sources": x["scores"] or {}}
        out = {"threats": [resp(x) for x in threats], "proposals": [dict(x) for x in proposals], "lapsed": [dict(x) for x in lapsed],
               "expiring": [dict(x) for x in expiring], "contested": [resp(x) for x in contested]}
        # Subjects, not lines: one CVE lifted in three scopes and newly exploited counts once.
        return {**out, "counts": {k: len(v) for k, v in out.items()}, "total": len({x["key"] for v in out.values() for x in v})}

    @r.get("/cert/summary")
    async def summary(me: Me) -> dict:
        """Decisions in force that apply to an open finding of the viewer's projects, by direction (the report), and the queue's size to the
        cyber cell and the auditor for the menu badge."""
        where, params = scoped(me, None, None)
        rows = await state["db"].fetch(
            "SELECT d.direction, count(*) AS n FROM cert_decisions d WHERE d.status = 'active' AND d.expires_at > now() AND EXISTS ("
            " SELECT 1 FROM projects p JOIN project_status s ON s.project_id = p.id, jsonb_array_elements(s.vuln_findings) f"
            f" WHERE {where} AND f->>'key' = d.key AND {applies('d')}) GROUP BY 1", *params)
        out: dict[str, Any] = {"active": {x["direction"]: x["n"] for x in rows}}
        if me.cyber or me.reads_all:
            q = await queue(me)
            out["queue"] = q["total"]
        return out

    return r
