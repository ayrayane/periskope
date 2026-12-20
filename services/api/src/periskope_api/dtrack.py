"""Dependency-Track views: the delivered versions (projects tagged « version-livree ») and their comparison, the follow-up sheet of a CVE, exceptions and VEX,
DT's work items, and the indicators for management. A viewer sees only the bricks of the projects they may see.

No `from __future__ import annotations` here: FastAPI resolves the closure-local dependencies from real annotations."""

import re
from functools import cmp_to_key
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from periskope_core.settings import dtrack_of, instances
from periskope_core.versions import below, fixed_in, package
from periskope_db import Viewer
from periskope_db import settings as hot
from periskope_db.dt import OUTSIDE
from periskope_db.vulns import HELD, RESPONSES

# Status of a DT finding: open, not concerned (VEX: not affected, false positive), an accepted exception, or resolved.
STATUS = ("CASE WHEN f.state = 'RESOLVED' THEN 'resolved' WHEN f.state IN ('NOT_AFFECTED', 'FALSE_POSITIVE') THEN 'not_concerned'"
          " WHEN f.suppressed OR f.response IN ('WILL_NOT_FIX', 'CAN_NOT_FIX') THEN 'exception' ELSE 'open' END")
# The feeds of the finding's CVE: Periskope's mirror first, else what DT says.
JOIN_FEEDS = ("LEFT JOIN vuln_kev k ON k.cve = f.key LEFT JOIN vuln_epss e ON e.cve = f.key LEFT JOIN vuln_epss_peak ep ON ep.cve = f.key"
              " LEFT JOIN vuln_certfr cf ON cf.cve = f.key")
SEV = "array_position(ARRAY['critical', 'high', 'medium', 'low', 'info', 'unknown'], f.severity)"
STALE_DAYS = 2
# The findings of DT versions that still run: an active brick of at least one active delivered version, or an active project in none.
IN_FORCE = ("dt_findings f JOIN dt_projects b ON b.uuid = f.project",
            ("b.active AND (NOT EXISTS (SELECT 1 FROM dt_members m WHERE m.project = b.uuid)"
             " OR EXISTS (SELECT 1 FROM dt_members m JOIN dt_trees t ON t.uuid = m.tree WHERE m.project = b.uuid AND t.active))"))
# The active delivered versions a brick b runs in, or « outside any » for a project in none.
TREES = (f"coalesce((SELECT string_agg(t.name, ', ' ORDER BY t.name) FROM dt_members m JOIN dt_trees t ON t.uuid = m.tree"
         f" WHERE m.project = b.uuid AND t.active), '{OUTSIDE}')")


def fix(osv: dict[str, list], purl: str | None, version: str | None, ghsa: list[str] | None) -> tuple[str, str | None]:
    """The fix of one finding: the first of its GitHub advisories (affected ranges read from DT's mirror) that covers the package
    and version in use says ("fixed", version), ("no_fix", None) or, when none does, ("unknown", None)."""
    pkg = package(purl)
    for g in ghsa or []:
        if pkg and version and g in osv and (verdict := fixed_in(osv[g], *pkg, version))[0] != "unknown":
            return verdict
    return "unknown", None


def major(current: str | None, target: str | None) -> bool:
    """The update crosses a major version (1.x → 2.x): it may break the API, so it is planned with tests, not merged blind."""
    a, b = (re.match(r"\d+", v or "") for v in (current, target))
    return bool(a and b and int(b[0]) > int(a[0]))


async def osv_records(db, ids) -> dict[str, list]:
    return {r["id"]: r["affected"] for r in await db.fetch("SELECT id, affected FROM vuln_osv WHERE id = ANY($1) AND affected IS NOT NULL", sorted(ids))}


def configured() -> bool:
    """At least one workspace has its Dependency-Track."""
    return any(dtrack_of(i) for i in instances().values())


def router(state: dict[str, Any], current, scoped) -> APIRouter:
    Me = Annotated[Viewer, Depends(current)]
    Env = Annotated[Literal["prod", "test", "dev", "none"] | None, Query(alias="env")]
    r = APIRouter(prefix="/api/v1")

    async def response_sql() -> str:
        """SSVC response of DT finding f in tree t: a delivered version runs in prod; outside them, no environment is known: counted as prod.
        The policy on DT's own data: the project's environment profile and the CERT's decisions apply in the vulnerability views (vulns.rules)."""
        threshold = (await hot.load(state["db"])).epss_high_pct / 100
        return (f"ssvc(f.kev OR k.cve IS NOT NULL OR cf.cve IS NOT NULL, coalesce(ep.score, e.score, f.epss), {threshold}, f.severity, f.vector,"
                f" coalesce(t.env, 'prod') = 'prod', coalesce(k.ransomware, false))")

    def visible(me: Viewer, instance=None, namespace=None, environment=None) -> tuple[str, list]:
        """Bricks b of the viewer's projects; a brick no GitLab project matches is shown to those who read everything."""
        where, params = scoped(me, instance, namespace, environment)
        if (me.admin or me.reads_all) and not (instance or namespace or environment):
            return f"(b.project_id IS NULL OR EXISTS (SELECT 1 FROM projects p WHERE p.id = b.project_id AND {where}))", params
        return f"EXISTS (SELECT 1 FROM projects p WHERE p.id = b.project_id AND {where})", params

    @r.get("/dt/work")
    async def work(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> dict:
        """What DT says needs doing: running bricks without SBOM or deployed by tag, components without purl, lapsed exceptions, stale sources."""
        if not configured():
            return {"configured": False}
        cond, params = visible(me, instance, namespace, environment)
        # One line per brick, with every active delivered version it runs in.
        brick = ("SELECT b.uuid, b.name, b.version, b.components, b.no_purl, string_agg(t.name, ', ' ORDER BY t.name) AS tree, p.instance, p.path"
                 " FROM dt_bricks b JOIN dt_trees t ON t.uuid = b.root LEFT JOIN projects p ON p.id = b.project_id"
                 f" WHERE b.active AND t.active AND {cond}")
        per_brick = " GROUP BY b.uuid, b.name, b.version, b.components, b.no_purl, p.instance, p.path"
        db = state["db"]
        no_sbom = await db.fetch(f"{brick} AND b.bom_at IS NULL{per_brick} ORDER BY tree, b.name LIMIT 200", *params)
        by_tag = await db.fetch(f"{brick} AND b.by_tag{per_brick} ORDER BY tree, b.name LIMIT 200", *params)
        no_purl = await db.fetch(f"{brick} AND b.no_purl > 0{per_brick} ORDER BY b.no_purl DESC, b.name LIMIT 200", *params)
        expired = await db.fetchval(
            f"SELECT count(*) FROM {IN_FORCE[0]} WHERE {IN_FORCE[1]} AND {STATUS} = 'exception' AND f.expires_on < current_date AND {cond}", *params)
        stale = await db.fetch(
            f"SELECT name, completed_at, via FROM vuln_sources WHERE completed_at IS NULL OR completed_at < now() - interval '{STALE_DAYS} days'")
        synced = await db.fetchval("SELECT max(synced_at) FROM dt_projects")
        return {"configured": True, "synced_at": synced, "no_sbom": [dict(x) for x in no_sbom], "by_tag": [dict(x) for x in by_tag],
                "no_purl": [dict(x) for x in no_purl], "expired_exceptions": expired, "stale_sources": [dict(x) for x in stale]}

    @r.get("/dt/versions")
    async def versions(me: Me) -> list[dict]:
        """Every delivered version: the visible bricks it holds and their open findings."""
        cond, params = visible(me)
        response = await response_sql()
        rows = await state["db"].fetch(
            f"SELECT t.uuid, t.name, t.env, t.active, t.synced_at, count(DISTINCT b.uuid) AS bricks,"
            f" count(DISTINCT b.uuid) FILTER (WHERE b.bom_at IS NULL) AS no_sbom,"
            f" count(DISTINCT f.key) FILTER (WHERE b.active AND {STATUS} = 'open') AS open,"
            f" count(DISTINCT f.key) FILTER (WHERE b.active AND {STATUS} = 'open' AND {response} = 'immediate') AS immediate"
            f" FROM dt_trees t JOIN dt_bricks b ON b.root = t.uuid"
            f" LEFT JOIN dt_findings f ON f.project = b.uuid {JOIN_FEEDS}"
            f" WHERE {cond} GROUP BY t.uuid, t.name, t.env, t.active, t.synced_at ORDER BY t.env, t.active DESC, t.name DESC", *params)
        return [dict(x) for x in rows]

    async def tree_findings(me: Viewer, uuid: str) -> tuple[dict, list[dict], list[dict]]:
        cond, params = visible(me)
        db = state["db"]
        tree = await db.fetchrow("SELECT uuid, name, env, active, synced_at FROM dt_trees WHERE uuid = $1", uuid)
        if tree is None:
            raise HTTPException(404, "version introuvable")
        params = [*params, uuid]
        n = f"${len(params)}"
        bricks = await db.fetch(
            "SELECT b.uuid, b.name, b.version, b.active, b.bom_at IS NOT NULL AS sbom, b.by_tag, b.components, b.no_purl, p.instance, p.path"
            f" FROM dt_bricks b LEFT JOIN projects p ON p.id = b.project_id WHERE b.root = {n} AND {cond} ORDER BY b.name", *params)
        if not bricks:
            raise HTTPException(404, "version introuvable")
        response = await response_sql()
        found = await db.fetch(
            f"SELECT f.key, bool_or(f.cve) AS cve, min(f.title) AS title, min({SEV}) AS rank, min(array_position(ARRAY['immediate', 'out_of_cycle', 'scheduled', 'deferred'], {response})) AS rrank,"
            f" bool_or(f.kev OR k.cve IS NOT NULL) AS kev, max(coalesce(ep.score, e.score, f.epss)) AS epss,"
            f" array_agg(DISTINCT b.name || ' ' || coalesce(b.version, '') || ' · ' || coalesce(f.component_name, '') || '@' || coalesce(f.component_version, '')) AS where_"
            f" FROM dt_findings f JOIN dt_bricks b ON b.uuid = f.project JOIN dt_trees t ON t.uuid = b.root {JOIN_FEEDS}"
            f" WHERE b.root = {n} AND b.active AND {STATUS} = 'open' AND {cond} GROUP BY f.key ORDER BY rrank, rank, f.key", *params)
        sev = ("critical", "high", "medium", "low", "info", "unknown")
        resp = ("immediate", "out_of_cycle", "scheduled", "deferred")
        items = [{"key": x["key"], "cve": x["cve"], "title": x["title"], "severity": sev[x["rank"] - 1], "response": resp[x["rrank"] - 1],
                  "kev": x["kev"], "epss": x["epss"], "where": sorted(x["where_"])} for x in found]
        return dict(tree), [dict(b) for b in bricks], items

    @r.get("/dt/versions/{uuid}")
    async def version(uuid: str, me: Me) -> dict:
        tree, bricks, items = await tree_findings(me, uuid)
        return {"tree": tree, "bricks": bricks, "findings": items}

    @r.get("/dt/compare")
    async def compare(me: Me, a: str = Query(..., max_length=64), b: str = Query(..., max_length=64)) -> dict:
        """Two versions side by side: brick versions that changed, CVEs only in one of them, CVEs in both."""
        ta, ba, fa = await tree_findings(me, a)
        tb, bb, fb = await tree_findings(me, b)
        ka, kb = {x["key"]: x for x in fa}, {x["key"]: x for x in fb}
        va, vb = {x["name"]: x["version"] for x in ba}, {x["name"]: x["version"] for x in bb}
        changed = [{"name": n, "a": va.get(n), "b": vb.get(n)} for n in sorted(va.keys() | vb.keys()) if va.get(n) != vb.get(n)]
        return {"a": ta, "b": tb, "bricks": changed, "only_a": [ka[k] for k in ka if k not in kb],
                "only_b": [kb[k] for k in kb if k not in ka], "both": [kb[k] for k in kb if k in ka]}

    @r.get("/dt/cve/{key}")
    async def cve(key: str, me: Me) -> dict:
        """The follow-up sheet of a CVE: its NVD record, every running version where DT found it with its analysis (in a delivered version, else outside any), the
        declared versions of those bricks that no longer carry it, and the ledger of the projects (opened, closed, deadline)."""
        cond, params = visible(me)
        db = state["db"]
        params = [*params, key]
        n = f"${len(params)}"
        response = await response_sql()
        # One line per version, brick and component: a GHSA and its CVE alias are the same finding (the NVD's reading first).
        places = await db.fetch(
            f"SELECT * FROM (SELECT DISTINCT ON (t.uuid, b.uuid, f.component) t.env AS tree_env,"
            f" t.uuid AS tree_uuid, coalesce(t.name, '{OUTSIDE}') AS tree, CASE WHEN t.uuid IS NULL THEN 'none' END AS env, coalesce(t.active, true) AS tree_active, b.name AS brick, b.version, b.active, p.instance, p.path,"
            f" f.component_name, f.component_version, f.purl, f.ghsa, f.title, f.severity, f.vector, f.source, f.scope, f.kev OR k.cve IS NOT NULL AS kev, coalesce(ep.score, e.score, f.epss) AS epss,"
            f" f.state, f.response AS analysis_response, f.justification, f.detail, f.analysed_at, f.expires_on, f.attributed_at,"
            f" {STATUS} AS status, {response} AS response"
            f" FROM dt_findings f JOIN dt_projects b ON b.uuid = f.project LEFT JOIN dt_bricks m ON m.uuid = b.uuid LEFT JOIN dt_trees t ON t.uuid = m.root"
            f" LEFT JOIN projects p ON p.id = b.project_id {JOIN_FEEDS} WHERE f.key = {n} AND {cond}"
            f" ORDER BY t.uuid, b.uuid, f.component, f.source = 'NVD' DESC, f.vuln) x ORDER BY tree_env IS NULL, tree_env, tree DESC, brick", *params)
        # Same bricks, in a delivered version where the CVE is absent: the versions already updated.
        fixed = await db.fetch(
            f"SELECT DISTINCT t.name AS tree, t.env, t.active AS tree_active, b.name AS brick, b.version, b.active FROM dt_bricks b JOIN dt_trees t ON t.uuid = b.root"
            f" WHERE b.bom_at IS NOT NULL AND {cond} AND b.project_id IN (SELECT x.project_id FROM dt_findings g JOIN dt_projects x ON x.uuid = g.project WHERE g.key = {n})"
            f" AND NOT EXISTS (SELECT 1 FROM dt_findings g WHERE g.project = b.uuid AND g.key = {n}) ORDER BY b.name, b.version", *params)
        where, lparams = scoped(me, None, None)
        lparams = [*lparams, key]
        ledger = await db.fetch(
            f"SELECT p.instance, p.path, l.opened_at, l.closed_at, l.response, l.deadline_at FROM vuln_ledger l JOIN projects p ON p.id = l.project_id"
            f" WHERE l.key = ${len(lparams)} AND {where} ORDER BY l.opened_at", *lparams)
        if not places and not ledger:
            raise HTTPException(404, "CVE introuvable")
        # The GitLab issues opened from Periskope for it, and the instances where a person may open one with their own account.
        from periskope_api.fixit import enabled  # fixit reads this module's STATUS
        issues = await db.fetch(f"SELECT p.instance, p.path, i.iid, i.url FROM cve_issues i JOIN projects p ON p.id = i.project_id"
                                f" WHERE i.key = ${len(lparams)} AND {where}", *lparams)
        # The NVD record from DT's mirror (scheduler dtrack.nvd): the sheet describes the CVE without Internet.
        nvd = await db.fetchval("SELECT record FROM vuln_nvd WHERE key = $1", key)
        # Each place with the version of its component that fixes the CVE: the update to plan.
        osv = await osv_records(db, {g for x in places for g in x["ghsa"] or []})
        rows = []
        for x in places:
            row = {k: v for k, v in dict(x).items() if k not in ("tree_env", "purl", "ghsa")}
            row["fix"], row["fixed_in"] = fix(osv, x["purl"], x["component_version"], x["ghsa"])
            row["major"] = major(x["component_version"], row["fixed_in"])
            rows.append(row)
        return {"key": key, "nvd": nvd, "places": rows, "fixed_in": [dict(x) for x in fixed],
                "ledger": [dict(x) for x in ledger], "issues": [dict(x) for x in issues],
                "issue_instances": sorted({x["instance"] for x in ledger if enabled(x["instance"])})}

    @r.get("/dt/exceptions")
    async def exceptions(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> dict:
        """Accepted exceptions with their end date (lapsed first), and the CVEs declared not concerned (VEX) with their justification."""
        cond, params = visible(me, instance, namespace, environment)
        rows = await state["db"].fetch(
            f"SELECT f.key, f.title, f.severity, {STATUS} AS kind, f.state, f.justification, f.response, f.detail, f.analysed_at, f.expires_on,"
            f" f.expires_on < current_date AS expired, b.name AS brick, b.version, {TREES} AS tree, p.instance, p.path"
            f" FROM {IN_FORCE[0]} LEFT JOIN projects p ON p.id = b.project_id WHERE {IN_FORCE[1]} AND {STATUS} IN ('exception', 'not_concerned') AND {cond}"
            f" ORDER BY {STATUS}, f.expires_on NULLS LAST, f.key, b.name LIMIT 2000", *params)
        items = [dict(x) for x in rows]
        return {"exceptions": [x for x in items if x["kind"] == "exception"], "not_concerned": [x for x in items if x["kind"] == "not_concerned"]}

    @r.get("/dt/quickwins")
    async def quickwins(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> list[dict]:
        """Quick wins: each component version that carries open CVEs in running versions, and the update that removes them: the first
        version that fixes every one of them (OSV records from Vulnerability-Lookup), else the latest release DT knows. Exploited and
        critical first. A transitive dependency moves with its parent."""
        cond, params = visible(me, instance, namespace, environment)
        exploited = "f.kev OR k.cve IS NOT NULL OR cf.cve IS NOT NULL"
        db = state["db"]
        rows = await db.fetch(
            f"SELECT f.component_name AS component, f.component_version AS version, min(f.purl) AS purl, max(f.latest_version) AS latest,"
            f" count(DISTINCT f.key) AS cves, count(DISTINCT f.key) FILTER (WHERE {exploited}) AS exploited,"
            f" count(DISTINCT f.key) FILTER (WHERE f.severity = 'critical') AS critical, count(DISTINCT f.key) FILTER (WHERE f.severity = 'high') AS high,"
            f" jsonb_agg(DISTINCT jsonb_build_object('key', f.key, 'severity', f.severity, 'exploited', {exploited}, 'ghsa', to_jsonb(f.ghsa))) AS keys,"
            f" jsonb_agg(DISTINCT jsonb_build_object('instance', p.instance, 'path', p.path, 'brick', b.name)) AS projects"
            f" FROM {IN_FORCE[0]} LEFT JOIN projects p ON p.id = b.project_id {JOIN_FEEDS}"
            f" WHERE {IN_FORCE[1]} AND {STATUS} = 'open' AND f.component_name <> '' AND {cond}"
            f" GROUP BY f.component_name, f.component_version ORDER BY exploited DESC, critical DESC, high DESC, cves DESC, min({SEV}), component LIMIT 100", *params)
        osv = await osv_records(db, {g for x in rows for k in x["keys"] for g in k.get("ghsa") or []})
        out = []
        for x in rows:
            w = dict(x)
            purl = w.pop("purl")
            for k in w["keys"]:
                k["fix"], k["fixed_in"] = fix(osv, purl, w["version"], k.pop("ghsa", None))
            known = [k["fixed_in"] for k in w["keys"] if k["fix"] == "fixed"]
            # The smallest version that fixes them all: the highest of their fixed versions.
            w["target"] = max(known, key=cmp_to_key(lambda a, b: -1 if below(a, b) else 1 if below(b, a) else 0)) if known else None
            w["fixed"], w["no_fix"] = len(known), sum(1 for k in w["keys"] if k["fix"] == "no_fix")
            w["major"] = major(w["version"], w["target"])
            out.append(w)
        return out

    @r.get("/indicators")
    async def indicators(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None,
                         months: int = Query(6, ge=1, le=24)) -> dict:
        """The five indicators for management (D11), month by month from the ledger: CVEs to fix « Immédiat » fixed on time, mean time to
        fix by SSVC response, stock past its deadline at each month's end; SBOM coverage of what runs in prod and exceptions, today."""
        where, params = scoped(me, instance, namespace, environment)
        db = state["db"]
        n = len(params) + 1
        monthly = await db.fetch(
            f"SELECT m.month, count(*) FILTER (WHERE l.response = 'immediate' AND l.closed_at >= m.month AND l.closed_at < m.month + interval '1 month' AND {HELD}) AS immediate_fixed,"
            " count(*) FILTER (WHERE l.response = 'immediate' AND l.closed_at >= m.month AND l.closed_at < m.month + interval '1 month'"
            f"   AND (l.deadline_at IS NULL OR l.closed_at <= l.deadline_at) AND {HELD}) AS immediate_on_time,"
            + ", ".join(f" avg(extract(epoch FROM l.closed_at - l.opened_at) / 86400) FILTER (WHERE l.response = '{k}' AND l.closed_at >= m.month"
                        f" AND l.closed_at < m.month + interval '1 month' AND {HELD}) AS days_{k}" for k in RESPONSES) +
            f", count(*) FILTER (WHERE l.opened_at < least(m.month + interval '1 month', now()) AND (l.closed_at IS NULL OR l.closed_at >= least(m.month + interval '1 month', now()))"
            f"   AND l.deadline_at < least(m.month + interval '1 month', now())) AS overdue_stock"
            f" FROM generate_series(date_trunc('month', now()) - make_interval(months => ${n} - 1), date_trunc('month', now()), interval '1 month') AS m(month)"
            f" LEFT JOIN (vuln_ledger l JOIN projects p ON p.id = l.project_id AND {where}) ON true GROUP BY m.month ORDER BY m.month", *params, months)
        cond, bparams = visible(me, instance, namespace, environment)
        sbom = await db.fetchrow(
            f"SELECT count(DISTINCT b.uuid) AS bricks, count(DISTINCT b.uuid) FILTER (WHERE b.bom_at IS NOT NULL) AS with_sbom FROM dt_bricks b JOIN dt_trees t ON t.uuid = b.root"
            f" WHERE b.active AND t.active AND coalesce(t.env, 'prod') = 'prod' AND {cond}", *bparams)
        exc = await db.fetchrow(
            f"SELECT count(*) FILTER (WHERE f.expires_on >= current_date) AS active, count(*) FILTER (WHERE f.expires_on < current_date) AS expired"
            f" FROM {IN_FORCE[0]} WHERE {IN_FORCE[1]} AND {STATUS} = 'exception' AND {cond}", *bparams)
        return {"months": [{"month": x["month"].date().isoformat(), "immediate_fixed": x["immediate_fixed"], "immediate_on_time": x["immediate_on_time"],
                            "days": {k: None if x[f"days_{k}"] is None else round(float(x[f"days_{k}"]), 1) for k in RESPONSES}, "overdue_stock": x["overdue_stock"]} for x in monthly],
                "sbom": dict(sbom) if configured() else None, "exceptions": dict(exc) if configured() else None}

    return r
