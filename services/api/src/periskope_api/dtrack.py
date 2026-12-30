"""Dependency-Track views: the delivered versions (projects tagged « version-livree »), whether each may be shipped and their comparison, where
a component is used, the follow-up sheet of a CVE, exceptions and VEX, DT's work items, and the indicators for management. A viewer sees
only the bricks of the projects they may see.

No `from __future__ import annotations` here: FastAPI resolves the closure-local dependencies from real annotations."""

import re
from collections import defaultdict
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from itertools import groupby
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from periskope_core.recipes import recipe
from periskope_core.settings import dtrack_of, instances
from periskope_core.versions import fixed_in, major, order, package, update
from periskope_db import Viewer
from periskope_db import settings as hot
from periskope_db.dt import OUTSIDE
from periskope_db.tracking import by_month
from periskope_db.vulns import OPEN, RESPONSES, STATUS

# The feeds of the finding's CVE: Periskope's mirror first, else what DT says.
JOIN_FEEDS = ("LEFT JOIN vuln_kev k ON k.cve = f.key LEFT JOIN vuln_epss e ON e.cve = f.key LEFT JOIN vuln_epss_peak ep ON ep.cve = f.key"
              " LEFT JOIN vuln_certfr cf ON cf.cve = f.key")
# The project's open line in the ledger for finding f of brick b: the response that holds there, once its profile and the cyber cell's
# decisions apply, and its deadline.
JOIN_LEDGER = "LEFT JOIN vuln_ledger l ON l.project_id = b.project_id AND l.key = f.key AND l.closed_at IS NULL"
SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"]
SEV = f"array_position(ARRAY{SEVERITIES}, f.severity)"
EXPLOITED = "(f.kev OR k.cve IS NOT NULL OR cf.cve IS NOT NULL)"
STALE_DAYS = 2
# How many projects one update, or one component version, lists.
CARRIERS = 50
# How many versions of components one search lists, and how many names it looks into.
FOUND, MATCHES = 100, 5000
NEVER = datetime.max.replace(tzinfo=UTC)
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
        if pkg and version and g in osv and (verdict := fixed_in(osv[g], *pkg, version))[0] in ("fixed", "no_fix"):
            return verdict
    return "unknown", None


def plan(osv: dict[str, list], purl: str | None, version: str | None, found: list[dict], key: str | None = None) -> dict[str, Any]:
    """The one update of a component version for all its CVEs: `target`, the version to move to now; `beyond`, the major one that fixes the
    rest; how many of the CVEs the target removes and how many have no fix yet. `keys`: one entry per CVE, the exploited and most severe
    first, with its own fixed version, whether the target removes it (`gone`) and `fix`: "fixed" when the target or the major one does.
    With `key`, the target is the version that removes this CVE, even when a nearer one removes others."""
    # DT finds a CVE twice when the NVD and GitHub both have it: the worst severity, the advisories of both.
    keys: dict[str, dict] = {}
    for x in found:
        k = keys.setdefault(x["key"], {**{f: x[f] for f in ("key", "title", "severity", "exploited") if f in x}, "ghsa": []})
        k["severity"], k["exploited"] = min(k["severity"], x["severity"], key=SEVERITIES.index), k["exploited"] or x["exploited"]
        k["ghsa"] += [g for g in x["ghsa"] or [] if g not in k["ghsa"]]
    pkg = package(purl) if version else None
    records = {name: [osv[g] for g in k.pop("ghsa") if pkg and g in osv] for name, k in keys.items()}

    def removed(to: str | None) -> set[str]:
        """The CVEs whose advisories cover the version in use, and none of them the other one."""
        covers = lambda name, v: any(fixed_in(r, *pkg, v)[0] != "clear" for r in records[name])
        return {name for name in keys if to and covers(name, version) and not covers(name, to)}

    target, beyond = update([r for rs in records.values() for r in rs], *pkg, version) if pkg else (None, None)
    # A version that removes none is no update: of two advisories on one CVE, one may say « fixed » where the other still covers it.
    now, later = removed(target), removed(beyond)
    serves = lambda gone: key in gone if key else bool(gone)
    if not serves(now):
        target, beyond, now, later = (beyond, None, later, set()) if serves(later) else (None, None, set(), set())
    for name, k in keys.items():
        verdicts = [fixed_in(r, *pkg, version) for r in records[name]]
        k["fixed_in"], k["gone"] = next((v for _, v in verdicts if v), None), name in now
        k["fix"] = "fixed" if name in now | later else "no_fix" if any(v == "no_fix" for v, _ in verdicts) else "unknown"
    rows = sorted(keys.values(), key=lambda k: (not k["exploited"], SEVERITIES.index(k["severity"]), k["key"]))
    return {"target": target, "beyond": beyond, "major": major(version, target), "fixed": len(now), "no_fix": sum(k["fix"] == "no_fix" for k in rows), "keys": rows}


def response_of(rank: int | None) -> str | None:
    return RESPONSES[rank - 1] if rank else None


def issue_of(x: Mapping[str, Any]) -> dict | None:
    """The GitLab issue opened for a CVE in a project, as the collector last read it: where it stands and who holds it."""
    return {k: x.get(k) for k in ("iid", "url", "state", "assignees", "mrs")} if x["iid"] else None


def carriers(rows: list[dict], about: set[str], writable: set[str]) -> list[dict]:
    """The projects an update is for, the most urgent first: one line per project, whatever its bricks (a brick of no project has its own),
    with the earliest deadline, its most urgent CVE among those the update is `about` and the issue already opened for one of these.
    `writable`: the workspaces where people open issues from Periskope."""
    out: dict[tuple, dict] = {}
    for x in sorted(rows, key=lambda x: (x["key"] not in about, x["rank"] or 9, x["key"])):
        p = out.setdefault((x["instance"], x["path"] or x["brick"]), dict(x))
        p["rank"] = min(filter(None, (p["rank"], x["rank"])), default=None)
        p["deadline_at"] = min(filter(None, (p["deadline_at"], x["deadline_at"])), default=None)
        if not p["iid"] and x["key"] in about:
            p.update(issue_of(x) or {})
    found = sorted(out.values(), key=lambda p: (p["rank"] or 9, p["deadline_at"] or NEVER, p["path"] or p["brick"]))
    return [{"instance": p["instance"], "path": p["path"], "brick": p["brick"], "key": p["key"], "response": response_of(p["rank"]), "deadline_at": p["deadline_at"],
             "issue": issue_of(p), "can_issue": p["instance"] in writable} for p in found]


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
        synced = {x["instance"]: x["at"] for x in await db.fetch("SELECT instance, max(synced_at) AS at FROM dt_projects GROUP BY 1")}
        # The reader's workspaces whose own Dependency-Track said nothing, or nothing lately: another one's freshness hides theirs.
        where, seen = scoped(me, instance, namespace, environment)
        linked = {slug for slug, i in instances().items() if dtrack_of(i)}
        mine = sorted(linked & {x["instance"] for x in await db.fetch(f"SELECT DISTINCT p.instance FROM projects p WHERE {where}", *seen)})
        old = datetime.now(UTC) - timedelta(days=STALE_DAYS)
        return {"configured": True, "synced_at": max(synced.values(), default=None), "silent": [{"instance": s, "synced_at": synced.get(s)} for s in mine if not synced.get(s) or synced[s] < old],
                "no_sbom": [dict(x) for x in no_sbom], "by_tag": [dict(x) for x in by_tag],
                "no_purl": [dict(x) for x in no_purl], "expired_exceptions": expired, "stale_sources": [dict(x) for x in stale]}

    @r.get("/dt/versions")
    async def versions(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> list[dict]:
        """Every delivered version: the visible bricks it holds, their open findings, and what stands in the way of shipping it (a CVE to
        fix now, one past its deadline, an exception run out, a brick without its SBOM). `partial`: it holds other bricks, out of the scope
        or of the reader's sight, about which nothing is said: such a version is never « ready »."""
        cond, params = visible(me, instance, namespace, environment)
        response = f"coalesce(l.response, {await response_sql()})"
        rows = await state["db"].fetch(
            f"SELECT t.uuid, t.name, t.env, t.active, t.synced_at, count(DISTINCT b.uuid) AS bricks,"
            f" (SELECT count(DISTINCT o.uuid) FROM dt_bricks o WHERE o.root = t.uuid AND o.active) > count(DISTINCT b.uuid) FILTER (WHERE b.active) AS partial,"
            f" count(DISTINCT b.uuid) FILTER (WHERE b.active AND b.bom_at IS NULL) AS no_sbom,"
            f" count(DISTINCT f.key) FILTER (WHERE b.active AND {STATUS} = 'open') AS open,"
            f" count(DISTINCT f.key) FILTER (WHERE b.active AND {STATUS} = 'open' AND {response} = 'immediate') AS immediate,"
            f" count(DISTINCT f.key) FILTER (WHERE b.active AND {STATUS} = 'open' AND l.deadline_at < now()) AS overdue,"
            f" count(DISTINCT f.key) FILTER (WHERE b.active AND {STATUS} = 'exception' AND f.expires_on < current_date) AS expired"
            f" FROM dt_trees t JOIN dt_bricks b ON b.root = t.uuid"
            f" LEFT JOIN dt_findings f ON f.project = b.uuid {JOIN_FEEDS} {JOIN_LEDGER}"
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
        response = f"coalesce(l.response, {await response_sql()})"
        found = await db.fetch(
            f"SELECT f.key, bool_or(f.cve) AS cve, min(f.title) AS title, min({SEV}) AS rank, min(array_position(ARRAY['immediate', 'out_of_cycle', 'scheduled', 'deferred'], {response})) AS rrank,"
            f" min(l.deadline_at) AS deadline_at,"
            f" bool_or(f.kev OR k.cve IS NOT NULL) AS kev, max(coalesce(ep.score, e.score, f.epss)) AS epss,"
            f" array_agg(DISTINCT b.name || ' ' || coalesce(b.version, '') || ' · ' || coalesce(f.component_name, '') || '@' || coalesce(f.component_version, '')) AS where_"
            f" FROM dt_findings f JOIN dt_bricks b ON b.uuid = f.project JOIN dt_trees t ON t.uuid = b.root {JOIN_FEEDS} {JOIN_LEDGER}"
            f" WHERE b.root = {n} AND b.active AND {STATUS} = 'open' AND {cond} GROUP BY f.key ORDER BY rrank, rank, f.key", *params)
        sev = ("critical", "high", "medium", "low", "info", "unknown")
        resp = ("immediate", "out_of_cycle", "scheduled", "deferred")
        items = [{"key": x["key"], "cve": x["cve"], "title": x["title"], "severity": sev[x["rank"] - 1], "response": resp[x["rrank"] - 1],
                  "kev": x["kev"], "epss": x["epss"], "deadline_at": x["deadline_at"], "where": sorted(x["where_"])} for x in found]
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
            f"SELECT p.instance, p.path, l.opened_at, l.closed_at, l.fixed, l.response, l.deadline_at FROM vuln_ledger l JOIN projects p ON p.id = l.project_id"
            f" WHERE l.key = ${len(lparams)} AND {where} ORDER BY l.opened_at", *lparams)
        if not places and not ledger:
            raise HTTPException(404, "CVE introuvable")
        # The GitLab issues opened from Periskope for it, and the instances where a person may open one with their own account.
        from periskope_api.fixit import enabled  # fixit reads this module's STATUS
        issues = await db.fetch(f"SELECT p.instance, p.path, i.iid, i.url, i.state, i.assignees, i.mrs FROM cve_issues i JOIN projects p ON p.id = i.project_id"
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

    @r.get("/dt/components")
    async def components(me: Me, q: Annotated[str, Query(min_length=2, max_length=200)], instance: str | None = None, namespace: str | None = None, environment: Env = None) -> dict:
        """Where a component is used, in every version that runs, whether or not a CVE names it: the first question when a flaw is announced.
        `q`: parts of its name and version. `read`: the versions whose components are known, `blind`: the projects without one, about which
        an absence proves nothing."""
        db = state["db"]
        cond, params = visible(me, instance, namespace, environment)
        where, seen = scoped(me, instance, namespace, environment)
        tables, runs = "dt_parts x JOIN dt_projects b ON b.uuid = x.project", IN_FORCE[1]
        read = await db.fetchval(f"SELECT count(*) FROM {tables} WHERE {runs} AND {cond}", *params)
        blind = await db.fetchval(f"SELECT count(*) FROM projects p WHERE {where} AND NOT EXISTS (SELECT 1 FROM {tables} WHERE {runs} AND b.project_id = p.id)", *seen)
        # shortcut: a look through the name of every component known (a tenth of a second for some hundred thousand); an index of their
        # trigrams beyond a million.
        words = [w for w in re.split(r"[\s@:/]+", q.lower()) if w]
        named = {x["id"]: x for x in await db.fetch(
            "SELECT id, name, version FROM dt_components WHERE NOT EXISTS (SELECT 1 FROM unnest($1::text[]) w WHERE strpos(lower(name || ' ' || version), w) = 0)"
            f" LIMIT {MATCHES + 1}", words)} if words else {}
        if len(named) > MATCHES:
            raise HTTPException(422, "trop de composants portent ce nom : écrivez-le en entier, ou ajoutez sa version")
        ids = f"${len(params) + 1}::int[]"
        # One look in the index of the lists per name, whatever the size of the lists.
        pairs = (f"SELECT h.id, b.uuid, b.name AS brick, b.version, b.project_id FROM unnest({ids}) AS h(id) JOIN dt_parts x ON x.components @> ARRAY[h.id]"
                 f" JOIN dt_projects b ON b.uuid = x.project WHERE {runs} AND {cond}")
        counts = await db.fetch(f"WITH pair AS MATERIALIZED ({pairs}) SELECT id, count(*) AS n, (SELECT count(DISTINCT coalesce(project_id::text, uuid)) FROM pair) AS projects FROM pair GROUP BY id",
                                *params, list(named))
        used = {x["id"]: x["n"] for x in counts}
        flaws = {(x["name"], x["version"]): x["n"] for x in await db.fetch(
            f"SELECT f.component_name AS name, coalesce(f.component_version, '') AS version, count(DISTINCT f.key) AS n FROM {IN_FORCE[0]}"
            f" WHERE f.component_name = ANY(${len(params) + 1}::text[]) AND {OPEN} AND {runs} AND {cond} GROUP BY 1, 2", *params, list({named[i]["name"] for i in used}))}
        clean = lambda i: (named[i]["name"], named[i]["version"]) not in flaws
        flawed = {named[i]["name"] for i in used if not clean(i)}
        # The component asked for before those whose name only holds it, those with a known flaw, then the most used; its versions together,
        # those with a known flaw first, then the latest.
        everywhere: dict[str, int] = defaultdict(int)
        for i, count in used.items():
            everywhere[named[i]["name"]] += count
        other = lambda name: words[0] not in re.split(r"[:/]", name.lower())
        shown = sorted(sorted(used, key=lambda i: order(named[i]["version"]), reverse=True), key=lambda i: (other(n := named[i]["name"]), n not in flawed, -everywhere[n], n, clean(i)))[:FOUND]
        places = await db.fetch(
            f"SELECT b.id, b.brick, b.version, p.instance, p.path, {TREES} AS trees FROM (SELECT *, row_number() OVER (PARTITION BY id ORDER BY brick, version) AS place FROM ({pairs}) pair) b"
            f" LEFT JOIN projects p ON p.id = b.project_id WHERE b.place <= {CARRIERS} ORDER BY b.id, b.place", *params, shown)
        at: dict[int, list] = defaultdict(list)
        for x in places:
            at[x["id"]].append({k: x[k] for k in ("instance", "path", "brick", "version", "trees")})
        return {"read": read, "blind": blind, "projects": counts[0]["projects"] if counts else 0, "count": len(used),
                "items": [{"name": (c := named[i])["name"], "version": c["version"] or None, "cves": flaws.get((c["name"], c["version"]), 0), "places": used[i], "projects": at[i]} for i in shown]}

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
    async def quickwins(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None,
                        project: Annotated[str | None, Query(max_length=500)] = None, key: Annotated[str | None, Query(max_length=64)] = None) -> list[dict]:
        """The updates to make, the most urgent first: each component version that carries open CVEs in running versions, the version that
        fixes them (`plan`, from the OSV records of DT's mirrors), how urgent it is where it runs, the issue already opened for it and the
        commands that do it. `project` (with its instance) keeps one project's, `key` those that fix one CVE."""
        cond, params = visible(me, instance, namespace, environment)
        if project:
            params = [*params, project]
            cond += f" AND p.path = ${len(params)}"
        if key:
            params = [*params, key]
            cond += f" AND (f.component_name, coalesce(f.component_version, '')) IN (SELECT component_name, coalesce(component_version, '') FROM dt_findings WHERE key = ${len(params)})"
        db = state["db"]
        # The open findings of the scope once, the hundred most urgent components, then the findings of these alone.
        rows = await db.fetch(
            f"WITH found AS MATERIALIZED (SELECT f.component_name AS component, coalesce(f.component_version, '') AS version, f.purl, f.latest_version AS latest, f.key, f.severity, f.ghsa,"
            f" {EXPLOITED} AS exploited, b.name AS brick, p.instance, p.path, array_position(ARRAY{list(RESPONSES)}, l.response) AS rank, l.deadline_at, i.iid, i.url, i.state, i.assignees, i.mrs"
            f" FROM {IN_FORCE[0]} LEFT JOIN projects p ON p.id = b.project_id {JOIN_FEEDS}"
            f" LEFT JOIN vuln_ledger l ON l.project_id = b.project_id AND l.key = f.key AND l.closed_at IS NULL"
            f" LEFT JOIN cve_issues i ON i.project_id = b.project_id AND i.key = f.key"
            f" WHERE {IN_FORCE[1]} AND {OPEN} AND f.component_name <> '' AND {cond}),"
            f" first AS (SELECT component, version, row_number() OVER (ORDER BY min(rank) NULLS LAST, min(deadline_at) NULLS LAST, bool_or(exploited) DESC, min({SEV}), count(*) DESC,"
            f" component, version) AS place FROM found f GROUP BY component, version ORDER BY place LIMIT 100)"
            f" SELECT * FROM first JOIN found USING (component, version) ORDER BY place", *params)
        osv = await osv_records(db, {g for x in rows for g in x["ghsa"] or []})
        from periskope_api.fixit import enabled  # fixit reads this module's queries
        writable = {slug for slug in instances() if enabled(slug)}
        out = []
        for _, group in groupby(rows, key=lambda x: x["place"]):
            found = list(group)
            # Asked about one CVE: its own urgency and the projects where it is open, not those of the others the update removes.
            mine = [x for x in found if not key or x["key"] == key]
            if not mine:
                continue
            component, version = found[0]["component"], found[0]["version"] or None
            purl = min((x["purl"] for x in found if x["purl"]), default=None)
            w = plan(osv, purl, version, found, key)
            keys = w["keys"]
            # An issue is about a CVE this update removes.
            where = carriers(mine, {k["key"] for k in keys if k["gone"] or not w["target"]}, writable)
            out.append({"component": component, "version": version, "latest": max((x["latest"] for x in found if x["latest"]), default=None), **w,
                        "cves": len(keys), "exploited": sum(k["exploited"] for k in keys), **{s: sum(k["severity"] == s for k in keys) for s in ("critical", "high")},
                        "response": response_of(min((x["rank"] for x in mine if x["rank"]), default=None)), "deadline_at": min((x["deadline_at"] for x in mine if x["deadline_at"]), default=None),
                        # A list a person can go through; the count says how many more there are.
                        "projects": where[:CARRIERS], "project_count": len(where),
                        "recipe": recipe(purl, component, version, w["target"], [k["key"] for k in keys if k["gone"] or not w["target"]])})
        return out

    @r.get("/indicators")
    async def indicators(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None,
                         months: int = Query(6, ge=1, le=24)) -> dict:
        """The five indicators for management (D11), month by month from the ledger: CVEs to fix « Immédiat » fixed on time, mean time to
        fix by SSVC response, what came, what was corrected, what is open and past its deadline at each month's end; SBOM coverage of
        what runs in prod and exceptions, today. No month before the first one followed: what was closed then is not known."""
        where, params = scoped(me, instance, namespace, environment)
        db = state["db"]
        cond, bparams = visible(me, instance, namespace, environment)
        sbom = await db.fetchrow(
            f"SELECT count(DISTINCT b.uuid) AS bricks, count(DISTINCT b.uuid) FILTER (WHERE b.bom_at IS NOT NULL) AS with_sbom FROM dt_bricks b JOIN dt_trees t ON t.uuid = b.root"
            f" WHERE b.active AND t.active AND coalesce(t.env, 'prod') = 'prod' AND {cond}", *bparams)
        exc = await db.fetchrow(
            f"SELECT count(*) FILTER (WHERE f.expires_on >= current_date) AS active, count(*) FILTER (WHERE f.expires_on < current_date) AS expired"
            f" FROM {IN_FORCE[0]} WHERE {IN_FORCE[1]} AND {STATUS} = 'exception' AND {cond}", *bparams)
        return {"months": await by_month(db, where, params, months),
                "sbom": dict(sbom) if configured() else None, "exceptions": dict(exc) if configured() else None}

    return r
