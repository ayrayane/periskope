"""Dependency-Track, read only: its projects of a GitLab path, the delivered versions (projects the GitOps template builds from the
chosen brick versions) and their bricks, the components and findings of the versions that run, the analyses (VEX, exceptions) and
the freshness of its vulnerability sources. Periskope never writes to DT."""
from __future__ import annotations

import re
from collections.abc import Callable
from datetime import UTC, date, datetime, timedelta
from typing import Any

import asyncpg
import httpx
import structlog
from periskope_core.settings import dtrack_of, env, instances, secret
from periskope_core.versions import package
from periskope_db import settings as hot
from periskope_db.dt import SEVERITIES, is_exception, rebuild

log = structlog.get_logger()

PAGE = 500
# The tag the GitOps template puts on the DT project of a delivered version (« CMS » version « 5.2.0 »).
DELIVERY = "version-livree"
# The end date of an exception, written in its DT analysis detail (from the VEX file): « expire 2027-03-01 », « échéance : … ».
EXPIRES = re.compile(r"(?:expir\w*|échéance|until|jusqu'au)\D{0,15}(\d{4}-\d{2}-\d{2})", re.IGNORECASE)


def workspaces() -> dict[str, tuple[str, str]]:
    """Workspace slug → (URL, Secret name) of its Dependency-Track, for the workspaces that have one."""
    return {slug: dt for slug, i in instances().items() if (dt := dtrack_of(i))}


def configured() -> bool:
    return bool(workspaces())


def client(url: str, key_secret: str, **kw: Any) -> httpx.AsyncClient:
    from periskope_scheduler.feeds import trust
    key = (secret(key_secret) / "apiKey").read_text().strip()
    return httpx.AsyncClient(base_url=url + "/api", headers={"X-Api-Key": key}, timeout=httpx.Timeout(60, connect=10), verify=trust(), **kw)


async def pages(dt: httpx.AsyncClient, path: str, keep: Callable[[dict], Any] = lambda x: x, **params: Any) -> list[Any]:
    """Every item of a paginated list, `keep` taking from each one what will be used: DT's own are ten times larger."""
    out: list[Any] = []
    for number in range(1, 10_000):
        resp = await dt.get(path, params={**params, "pageSize": PAGE, "pageNumber": number})
        resp.raise_for_status()
        batch = resp.json()
        out += map(keep, batch)
        if len(batch) < PAGE:
            return out
    return out


def version_of(p: dict) -> dict:
    """What the sync uses of a DT project: DT keeps one per GitLab tag, tens of thousands in the end."""
    return {**{k: p.get(k) for k in ("uuid", "name", "version", "lastBomImport")}, "active": p.get("active", True),
            "tags": {t.get("name", "").lower() for t in p.get("tags") or []}}


def part(c: dict) -> tuple[str, str, str]:
    """A component as it is looked for: what tells it apart (its purl without qualifiers, else its name and version), name and version."""
    name, version = ":".join(filter(None, (c.get("group"), c.get("name")))), c.get("version") or ""
    return re.split(r"[?#]", c.get("purl") or "")[0] or f"{name}@{version}", name or "?", version


async def part_ids(db: asyncpg.Pool, components: list[tuple[str, str, str]]) -> list[int]:
    """The ids of a version's components, those never seen before added. Only them: a sequence moves even on a conflict, and half a
    million components an hour would exhaust it."""
    refs, names, versions = zip(*dict.fromkeys(components), strict=True) if components else ((), (), ())
    await db.execute("INSERT INTO dt_components (ref, name, version) SELECT DISTINCT ON (u.ref) u.ref, u.name, u.version FROM unnest($1::text[], $2::text[], $3::text[]) AS u(ref, name, version)"
                     " WHERE NOT EXISTS (SELECT 1 FROM dt_components c WHERE c.ref = u.ref)", refs, names, versions)
    return [r["id"] for r in await db.fetch("SELECT id FROM dt_components WHERE ref = ANY($1::text[]) ORDER BY id", refs)]


def ms(value: Any) -> datetime | None:
    return datetime.fromtimestamp(value / 1000, UTC) if isinstance(value, (int, float)) else None


def finding_row(f: dict) -> dict:
    """One DT finding as Periskope keeps it: keyed by CVE (an alias when DT names it otherwise, e.g. a GHSA), else DT's own id."""
    c, v, a = f.get("component") or {}, f.get("vulnerability") or {}, f.get("analysis") or {}
    cve = v.get("vulnId") if str(v.get("vulnId", "")).startswith("CVE-") else next(
        (x.get("cveId") for x in v.get("aliases") or [] if x.get("cveId")), None)
    severity = str(v.get("severity") or "").lower()
    description = (v.get("description") or "").lstrip()
    return {
        "component": c.get("uuid"), "vuln": v.get("uuid"), "key": cve or v.get("vulnId") or "?", "cve": cve is not None,
        "severity": severity if severity in SEVERITIES else "unknown",
        "title": v.get("title") or v.get("subtitle") or (v.get("description") or "")[:160] or None,
        "component_name": ":".join(filter(None, (c.get("group"), c.get("name")))), "component_version": c.get("version"), "purl": c.get("purl"),
        # The newest release DT's repository analysis found (Maven Central, npm… or the Nexus proxy that mirrors them).
        "latest_version": c.get("latestVersion"),
        # Its GitHub advisories: their affected ranges in DT say which version fixes each package line (advisories below).
        "ghsa": sorted({x for x in [v.get("vulnId"), *(al.get("ghsaId") for al in v.get("aliases") or [])] if str(x or "").startswith("GHSA-")}) or None,
        "vector": v.get("cvssV3Vector") or v.get("cvssV4Vector"), "kev": bool(v.get("isKev") or v.get("kev")), "epss": v.get("epssScore"),
        "state": a.get("state"), "suppressed": bool(a.get("isSuppressed")),
        "attributed_at": ms((f.get("attribution") or {}).get("attributedOn")),
        # Which database said it, and whether the component runs (CycloneDX scope: OPTIONAL and EXCLUDED do not).
        "source": v.get("source"), "scope": c.get("scope"),
        # Withdrawn by its CNA: NVD keeps the record with this description, and it is no vulnerability.
        "rejected": description.startswith(("** REJECT **", "Rejected reason:")),
    }


async def analysis(dt: httpx.AsyncClient, project: str, row: dict, exception_days: int) -> None:
    """The analysis trail of a finding someone decided on: its response, detail, date and, for an exception, its end."""
    resp = await dt.get("/v1/analysis", params={"project": project, "component": row["component"], "vulnerability": row["vuln"]})
    if resp.status_code == 404:
        return
    resp.raise_for_status()
    trail = resp.json()
    row["response"] = trail.get("analysisResponse")
    row["justification"] = trail.get("analysisJustification")
    row["detail"] = (trail.get("analysisDetails") or "")[:2000] or None
    row["analysed_at"] = max(filter(None, (ms(c.get("timestamp")) for c in trail.get("analysisComments") or [])), default=None)
    if is_exception(row):
        found = EXPIRES.search(row["detail"] or "")
        row["expires_on"] = (date.fromisoformat(found.group(1)) if found
                             else (row["analysed_at"] or datetime.now(UTC)).date() + timedelta(days=exception_days))


async def link(db: asyncpg.Pool, instance: str) -> dict[str, int]:
    """DT project name → Periskope project: DT mirrors GitLab, each project named by its full path (« cms/back/brique-a »)."""
    return {r["path"].lower(): r["id"] for r in await db.fetch("SELECT id, path FROM projects WHERE instance = $1", instance)}


async def sync(db: asyncpg.Pool) -> dict[str, int]:
    """Each workspace's Dependency-Track in turn; one down leaves the others read, and its own rows as they were."""
    done: dict[str, int] = {}
    failed = None
    for slug, (url, key) in workspaces().items():
        try:
            async with client(url, key) as c:
                for k, v in (await sync_one(db, c, slug)).items():
                    done[k] = done.get(k, 0) + v
                try:
                    await nvd(db, c, slug)
                    await advisories(db, c, slug)
                except Exception:
                    # The sheets and quick wins keep last week's records.
                    log.exception("dt_records_failed", instance=slug)
        except Exception as e:
            log.exception("dt_sync_failed", instance=slug)
            failed = e
    if failed and not done:
        raise failed
    return done


async def sync_one(db: asyncpg.Pool, dt: httpx.AsyncClient, instance: str) -> dict[str, int]:
    """Reads the delivered versions into dt_collections, their bricks and the DT projects of a GitLab path into dt_projects, which
    delivered versions hold which brick into dt_members, the findings of the versions that run (the bricks of the delivered versions,
    else the project's latest SBOM) into dt_findings, then rebuilds each project's open findings."""
    conf = await hot.load(db)
    projects = await link(db, instance)
    # listed: its components were read from this SBOM already.
    known = {r["uuid"]: r for r in await db.fetch("SELECT uuid, bom_at, components, no_purl, EXISTS (SELECT 1 FROM dt_parts x WHERE x.project = uuid) AS listed"
                                                  " FROM dt_projects WHERE instance = $1", instance)}
    every = {p["uuid"]: p for p in await pages(dt, "/v1/project", version_of, excludeInactive="false")}
    # A delivered version: a DT project tagged « version-livree », named after the product, its version the delivery's. Its SBOM is
    # the chosen brick versions merged, each brick a component named and versioned as its own DT project.
    deliveries = [p for p in every.values() if DELIVERY in p["tags"]]
    own = {(p["name"].lower(), p["version"]): p for p in every.values() if DELIVERY not in p["tags"]}
    # A brick: a component of a delivered version that is also a DT project of its own (same name, same version), whatever its name.
    # Its findings and analyses are read there, once, however many delivered versions hold it.
    # shortcut: every component of every delivered version is listed each hour; the bricks alone (onlyDirect) once DT's dependency graph is relied on.
    members: dict[tuple[str, str], None] = {}
    for d in deliveries:
        for group, name, version in await pages(dt, f"/v1/component/project/{d['uuid']}", lambda c: (c.get("group"), c["name"].lower(), c.get("version"))):
            names = [name] + ([f"{group}/{name}".lower()] if group else [])
            if hit := next((own[(n, version)] for n in names if (n, version) in own), None):
                members[(d["uuid"], hit["uuid"])] = None
    bricks = {u: every[u] for _, u in members}
    delivered = {d["uuid"] for d in deliveries}
    kept = bricks | {u: p for u, p in every.items() if p["name"].lower() in projects and u not in bricks and u not in delivered}
    latest: dict[int, dict] = {}
    for p in kept.values():
        pid = projects.get(p["name"].lower())
        if pid and p["uuid"] not in bricks and p["active"] and p["lastBomImport"] and p["lastBomImport"] > (latest[pid]["lastBomImport"] if pid in latest else 0):
            latest[pid] = p
    in_links = {projects.get(c["name"].lower()) for c in bricks.values()}
    rows: list[tuple] = []
    # The versions that run, and the components of those whose SBOM changed.
    running: list[str] = []
    parts: list[tuple[str, list[int]]] = []
    findings = 0
    # The findings wait in a table of this connection, not in memory: a thousand projects of sixty CVEs would not fit the scheduler's.
    async with db.acquire() as conn:
        await conn.execute("CREATE TEMP TABLE IF NOT EXISTS dt_found (LIKE dt_findings); TRUNCATE dt_found")
        for p in kept.values():
            pid, bom_at = projects.get(p["name"].lower()), ms(p["lastBomImport"])
            components = no_purl = None
            if bom_at and (p["uuid"] in bricks or (pid not in in_links and latest.get(pid) is p)):
                before = known.get(p["uuid"])
                # Components change only with a new SBOM: read again only then.
                if before and before["bom_at"] == bom_at and before["listed"]:
                    components, no_purl = before["components"], before["no_purl"]
                else:
                    held = await pages(dt, f"/v1/component/project/{p['uuid']}", lambda c: (part(c), bool(c.get("purl"))))
                    components, no_purl = len(held), sum(not purl for _, purl in held)
                    parts.append((p["uuid"], await part_ids(db, [c for c, _ in held])))
                found = [f for f in await pages(dt, f"/v1/finding/project/{p['uuid']}", finding_row, suppressed="true") if not f["rejected"]]
                for row in found:
                    if row["state"] not in (None, "NOT_SET") or row["suppressed"]:
                        await analysis(dt, p["uuid"], row, conf.exception_days)
                # A component in two places of one SBOM is one finding.
                records = list({(f["component"], f["vuln"]): (p["uuid"], *(f.get(c) for c in COLUMNS[1:])) for f in found}.values())
                await conn.copy_records_to_table("dt_found", records=records, columns=COLUMNS)
                running.append(p["uuid"])
                findings += len(found)
            rows.append((p["uuid"], p["name"], p["version"], p["active"], bom_at, "deploiement-par-tag" in p["tags"], components, no_purl, pid, instance))
        await store(conn, instance, deliveries, rows, list(members), running, parts)
    await sources(db, dt, instance)
    log.info("dt_synced", instance=instance, deliveries=len(deliveries), projects=len(rows), read=len(running), findings=findings)
    return {"deliveries": len(deliveries), "projects": len(rows), "read": len(running)}


COLUMNS = ("project", "component", "vuln", "key", "cve", "severity", "title", "component_name", "component_version", "purl", "vector", "kev", "epss",
           "state", "suppressed", "response", "justification", "detail", "analysed_at", "expires_on", "attributed_at", "source", "scope", "latest_version", "ghsa")


async def store(conn: asyncpg.Connection, instance: str, deliveries: list[dict], rows: list[tuple], members: list[tuple[str, str]],
                running: list[str], parts: list[tuple[str, list[int]]]) -> None:
    """What was read of the workspace's DT takes the place of what was known, at once: the screens never see half of it."""
    async with conn.transaction():
        await conn.execute("DELETE FROM dt_collections WHERE instance = $1", instance)
        await conn.executemany("INSERT INTO dt_collections (uuid, name, version, active, instance) VALUES ($1, $2, $3, $4, $5)",
                               [(k["uuid"], k["name"], k["version"], k["active"], instance) for k in deliveries])
        await conn.execute("DELETE FROM dt_projects WHERE instance = $1 AND NOT (uuid = ANY($2::text[]))", instance, [r[0] for r in rows])
        await conn.executemany(
            "INSERT INTO dt_projects (uuid, name, version, active, bom_at, by_tag, components, no_purl, project_id, instance, synced_at)"
            " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now()) ON CONFLICT (uuid) DO UPDATE SET name = $2, version = $3,"
            " active = $4, bom_at = $5, by_tag = $6, components = $7, no_purl = $8, project_id = $9, instance = $10, synced_at = now()", rows)
        await conn.execute("DELETE FROM dt_parts x USING dt_projects d WHERE d.uuid = x.project AND d.instance = $1 AND NOT (x.project = ANY($2::text[]))", instance, running)
        await conn.executemany("INSERT INTO dt_parts (project, components) VALUES ($1, $2) ON CONFLICT (project) DO UPDATE SET components = excluded.components", parts)
        # Emptied with dt_collections above (cascade): which delivered versions hold which brick, as read now.
        await conn.executemany("INSERT INTO dt_members (tree, project) VALUES ($1, $2)", members)
        # Findings of the versions no longer read are dropped with the others: only what runs is kept.
        await conn.execute("DELETE FROM dt_findings f USING dt_projects d WHERE d.uuid = f.project AND d.instance = $1", instance)
        await conn.execute(f"INSERT INTO dt_findings ({', '.join(COLUMNS)}) SELECT {', '.join(COLUMNS)} FROM dt_found; TRUNCATE dt_found")
        await rebuild(conn, instance)


async def sources(db: asyncpg.Pool, dt: httpx.AsyncClient, instance: str) -> None:
    """When each vulnerability source DT mirrors last completed; a source DT does not run (404) is left out."""
    for name in [n.strip() for n in env("DT_SOURCES", "nvd,github,osv").split(",") if n.strip()]:
        try:
            resp = await dt.get(f"/v2/vuln-data-sources/{name}/mirror-runs/latest")
            if resp.status_code == 404:
                await db.execute("DELETE FROM dt_sources WHERE instance = $1 AND name = $2", instance, name)
                continue
            resp.raise_for_status()
            run = resp.json()
        except httpx.HTTPError as e:
            await db.execute("INSERT INTO dt_sources (instance, name, error) VALUES ($1, $2, $3) ON CONFLICT (instance, name) DO UPDATE SET error = $3,"
                             " read_at = now()", instance, name, type(e).__name__)
            continue
        # The last completed run: a failed or running one keeps the previous date and says why.
        done = ms(run.get("completed_at")) if run.get("status") == "COMPLETED" else None
        await db.execute(
            "INSERT INTO dt_sources (instance, name, status, completed_at, error) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (instance, name)"
            " DO UPDATE SET status = $3, completed_at = COALESCE($4, dt_sources.completed_at), error = $5, read_at = now()",
            instance, name, run.get("status"), done, run.get("failure_reason"))


RECORDS_PER_RUN = 500
RECORDS_KEEP_DAYS = 7
URL = re.compile(r"https?://[^\s)\]>]+")


def nvd_record(v: dict) -> dict:
    """What the CVE sheet shows of DT's NVD record: DT writes the references as Markdown, kept as their bare addresses."""
    def when(x: Any) -> str | None:
        d = ms(x)
        return d.isoformat() if d else (x if isinstance(x, str) else None)
    return {"description": (v.get("description") or "").strip() or None, "published": when(v.get("published")), "updated": when(v.get("updated")),
            "cwes": [{"id": f"CWE-{c['cweId']}", "name": c.get("name")} for c in v.get("cwes") or [] if isinstance(c, dict) and c.get("cweId")],
            "references": list(dict.fromkeys(URL.findall(v.get("references") or "")))}


async def nvd(db: asyncpg.Pool, dt: httpx.AsyncClient, instance: str) -> dict[str, int]:
    """The NVD record of the workspace's CVEs from DT's NVD mirror, so a sheet reads without Internet. A record read (or known absent)
    stays a week; one that failed is tried again at the next sync."""
    keys = [r["key"] for r in await db.fetch(
        "SELECT DISTINCT f.key FROM dt_findings f JOIN dt_projects b ON b.uuid = f.project WHERE b.instance = $1 AND f.cve EXCEPT"
        f" SELECT key FROM vuln_nvd WHERE error IS NULL AND fetched_at > now() - interval '{RECORDS_KEEP_DAYS} days' ORDER BY 1 LIMIT {RECORDS_PER_RUN}", instance)]
    read = failed = 0
    for k in keys:
        try:
            resp = await dt.get(f"/v1/vulnerability/source/NVD/vuln/{k}")
            # Not in DT's NVD mirror (a GitHub advisory alone): an answer too.
            if resp.status_code != 404:
                resp.raise_for_status()
            record, error = (nvd_record(resp.json() or {}) if resp.status_code != 404 else None), None
            read += 1
        except (httpx.HTTPError, ValueError) as e:
            record, error = None, f"HTTP {e.response.status_code}" if isinstance(e, httpx.HTTPStatusError) else type(e).__name__
            failed += 1
        await db.execute("INSERT INTO vuln_nvd (key, record, error) VALUES ($1, $2, $3) ON CONFLICT (key) DO UPDATE SET"
                         " record = CASE WHEN excluded.error IS NULL THEN excluded.record ELSE vuln_nvd.record END, error = excluded.error, fetched_at = now()",
                         k, record, error)
    log.info("dt_nvd_read", instance=instance, read=read, failed=failed)
    return {"read": read, "failed": failed}


def affected(v: dict) -> list[dict]:
    """DT's affected components of an advisory (one per package and range) as OSV writes them, for versions.fixed_in: a range ending
    before a version gives that version as the fix; a range without an end has no fix yet.
    shortcut: a range starting after a version (versionStartExcluding) is read as starting at it; GitHub ranges rarely use it."""
    out = []
    for c in v.get("affectedComponents") or []:
        pkg = package(c.get("identity")) if c.get("identityType") == "PURL" else None
        if not pkg:
            continue
        entry = {"package": {"ecosystem": pkg[0], "name": pkg[1]}}
        if c.get("versionType") == "EXACT":
            entry["versions"] = [c["version"]] if c.get("version") else []
        else:
            start = c.get("versionStartIncluding") or c.get("versionStartExcluding") or "0"
            end = ({"fixed": c["versionEndExcluding"]} if c.get("versionEndExcluding")
                   else {"last_affected": c["versionEndIncluding"]} if c.get("versionEndIncluding") else None)
            entry["ranges"] = [{"type": "ECOSYSTEM", "events": [{"introduced": start}, *([end] if end else [])]}]
        out.append(entry)
    return out


async def advisories(db: asyncpg.Pool, dt: httpx.AsyncClient, instance: str) -> dict[str, int]:
    """The affected ranges of the GitHub advisories the workspace's findings name, from DT's GitHub mirror, else its OSV mirror (which
    carries the GHSA too): the version that fixes each CVE (updates, CVE sheet), without Internet. Kept a week, a day while it names no
    fixed version (the fix may come out tomorrow); one that failed is tried again at the next sync."""
    ids = [r["id"] for r in await db.fetch(
        "SELECT DISTINCT unnest(f.ghsa) AS id FROM dt_findings f JOIN dt_projects b ON b.uuid = f.project WHERE b.instance = $1 EXCEPT"
        f" SELECT id FROM vuln_osv WHERE error IS NULL AND fetched_at > now() - make_interval(days => CASE WHEN affected::text LIKE '%\"fixed\"%'"
        f" THEN {RECORDS_KEEP_DAYS} ELSE 1 END) ORDER BY 1 LIMIT {RECORDS_PER_RUN}", instance)]
    read = failed = 0
    for i in ids:
        try:
            for source in ("GITHUB", "OSV"):
                resp = await dt.get(f"/v1/vulnerability/source/{source}/vuln/{i}")
                if resp.status_code != 404:
                    break
            if resp.status_code != 404:
                resp.raise_for_status()
            rows, error = (affected(resp.json() or {}) if resp.status_code != 404 else []), None
            read += 1
        except (httpx.HTTPError, ValueError) as e:
            rows, error = None, f"HTTP {e.response.status_code}" if isinstance(e, httpx.HTTPStatusError) else type(e).__name__
            failed += 1
        await db.execute("INSERT INTO vuln_osv (id, affected, error) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET"
                         " affected = coalesce(excluded.affected, vuln_osv.affected), error = excluded.error, fetched_at = now()", i, rows, error)
    log.info("dt_advisories_read", instance=instance, read=read, failed=failed)
    return {"read": read, "failed": failed}
