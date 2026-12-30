"""Each project's Dependency-Track state (dt_state) from what DT holds: its bricks in the delivered versions (projects tagged « version-livree »)
and, outside them, its latest SBOM."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from typing import Any

import asyncpg

from periskope_db.environment import base_score

NOT_CONCERNED = {"NOT_AFFECTED", "FALSE_POSITIVE"}
CLOSED = NOT_CONCERNED | {"RESOLVED"}
SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")
OUTSIDE = "Dependency-Track (hors version livrée)"
# Two sources this far apart on a CVE's base score: the CERT arbitrates.
CONTESTED = 2.0
# In the SBOM, a component that is not needed at run time (a build or test dependency).
NOT_RUNTIME = {"OPTIONAL", "EXCLUDED"}


def is_exception(row: Mapping[str, Any]) -> bool:
    """An accepted risk: hidden or answered « will not / can not fix » without being declared not concerned or resolved."""
    return row.get("state") not in CLOSED and (row.get("suppressed") or row.get("response") in ("WILL_NOT_FIX", "CAN_NOT_FIX"))


def is_open(row: Mapping[str, Any]) -> bool:
    return row.get("state") not in CLOSED and not is_exception(row)


async def running(conn: asyncpg.Pool | asyncpg.Connection, project_id: int | None = None) -> list[asyncpg.Record]:
    """The versions that run (of one project, or all): the bricks of the delivered versions, without environment (production); for a
    project in none of them, its latest SBOM in DT, environment « none » (its topics then tell the exposure)."""
    return await conn.fetch(
        "SELECT * FROM (SELECT b.project_id, b.uuid, b.version, b.bom_at, b.by_tag, b.components, b.no_purl, t.name AS tree, t.env"
        " FROM dt_bricks b JOIN dt_trees t ON t.uuid = b.root WHERE b.active AND t.active AND b.project_id IS NOT NULL"
        " UNION ALL (SELECT DISTINCT ON (d.project_id) d.project_id, d.uuid, d.version, d.bom_at, d.by_tag, d.components, d.no_purl, $1, 'none'"
        "  FROM dt_projects d WHERE d.project_id IS NOT NULL AND d.active AND d.bom_at IS NOT NULL"
        "  AND NOT EXISTS (SELECT 1 FROM dt_bricks x WHERE x.project_id = d.project_id) ORDER BY d.project_id, d.bom_at DESC)) r"
        " WHERE $2::bigint IS NULL OR r.project_id = $2 ORDER BY tree, project_id", OUTSIDE, project_id)


def brick(b: asyncpg.Record) -> dict[str, Any]:
    return {"tree": b["tree"], "env": b["env"], "uuid": b["uuid"], "version": b["version"], "running": True,
            "sbom": b["bom_at"] is not None, "by_tag": b["by_tag"], "components": b["components"], "no_purl": b["no_purl"]}


# How many projects are merged at a time: the findings of a whole workspace would not fit the scheduler's memory.
AT_ONCE = 200


async def rebuild(conn: asyncpg.Connection, instance: str) -> None:
    """Each project of the workspace: its open findings across its running versions, one per CVE, with the environments it runs in."""
    mine = {r["id"] for r in await conn.fetch("SELECT id FROM projects WHERE instance = $1", instance)}
    runs: dict[int, list[asyncpg.Record]] = defaultdict(list)
    for b in await running(conn):
        if b["project_id"] in mine:
            runs[b["project_id"]].append(b)
    await conn.execute("DELETE FROM dt_state WHERE project_id = ANY($1::bigint[])", list(mine))
    ids = list(runs)
    for start in range(0, len(ids), AT_ONCE):
        some = ids[start:start + AT_ONCE]
        found = defaultdict(list)
        for f in await conn.fetch("SELECT project, key, cve, severity, title, component_name, component_version, vector, kev, epss, state, suppressed, response, attributed_at,"
                                  " source, scope FROM dt_findings WHERE project = ANY($1::text[])", [b["uuid"] for p in some for b in runs[p]]):
            if is_open(f):
                found[f["project"]].append(f)
        await conn.executemany("INSERT INTO dt_state (project_id, findings, bricks) VALUES ($1, $2, $3)",
                               [(p, merge(runs[p], found), [brick(b) for b in runs[p]]) for p in some])
    await count(conn, ids)


async def count(conn: asyncpg.Pool | asyncpg.Connection, projects: list[int]) -> None:
    """Their CVEs by severity, DT's and GitLab's together: counted when either changes, not at every read of project_status."""
    await conn.execute("UPDATE dt_state d SET vulns = vuln_counts(s.vuln_findings) FROM project_status s WHERE s.project_id = d.project_id AND d.project_id = ANY($1::bigint[])", projects)


def merge(bricks: list[asyncpg.Record], found: dict[str, list[asyncpg.Record]]) -> list[dict[str, Any]]:
    """The open findings of a project's running versions, one per CVE."""
    out: dict[str, dict[str, Any]] = {}
    for b in bricks:
        for f in found[b["uuid"]]:
            seen = f["attributed_at"].isoformat() if f["attributed_at"] else None
            item = out.setdefault(f["key"], {"key": f["key"], "cve": f["cve"], "severity": f["severity"], "title": f["title"] or f["key"],
                                             "type": "dependency_track", "detected_at": seen, "envs": [], "trees": [], "components": [],
                                             "vector": None, "kev": False, "epss": None, "scores": {}, "dev_only": True})
            if SEVERITIES.index(f["severity"]) < SEVERITIES.index(item["severity"]):
                item["severity"] = f["severity"]
            if seen and (item["detected_at"] is None or seen < item["detected_at"]):
                item["detected_at"] = seen
            item["kev"] |= f["kev"]
            item["epss"] = max(filter(lambda x: x is not None, (item["epss"], f["epss"])), default=None)
            # Each source's vector and score; the working vector is the highest scored (prudent), the spread tells a contested score.
            if f["vector"] and (value := base_score(f["vector"])) is not None:
                source = (f["source"] or "?").upper()
                if value >= item["scores"].get(source, {}).get("score", -1):
                    item["scores"][source] = {"vector": f["vector"], "score": value}
            elif f["vector"] and not item["vector"]:
                item["vector"] = f["vector"]
            item["dev_only"] &= (f["scope"] or "").upper() in NOT_RUNTIME
            # A delivered version runs in production; a version outside them, in no known environment.
            env = {None: "prod", "none": None}.get(b["env"], b["env"])
            for k, v in (("envs", env), ("trees", b["tree"]), ("components", f"{f['component_name']}@{f['component_version'] or ''}")):
                if v is not None and v not in item[k]:
                    item[k].append(v)
    for item in out.values():
        if item["scores"]:
            values = [x["score"] for x in item["scores"].values()]
            item["vector"] = max(item["scores"].values(), key=lambda x: x["score"])["vector"]
            item["contested"] = max(values) - min(values) >= CONTESTED
    return list(out.values())
