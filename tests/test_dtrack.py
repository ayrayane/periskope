"""Dependency-Track, read through a fake server answering as DT 5.2.1's OpenAPI describes it (v1 projects, components, findings,
analysis trail; v2 mirror runs), with delivered versions as projects tagged version-livree whose components are the chosen brick
versions: merge with GitLab's findings, SSVC, access, versions,
CVE sheet, exceptions, ledger, alerts."""
import asyncio
import os
import sys
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from periskope_db import Viewer, connect

sys.path.insert(0, os.path.dirname(__file__))
from test_integration import client, db  # noqa: F401 (fixtures)

NOW = datetime.now(UTC)
ms = lambda d: int(d.timestamp() * 1000)
RCE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"


def brick(u, name, version, bom=True, tags=()):
    return {"uuid": u, "name": name, "version": version, "active": True, "lastBomImport": ms(NOW - timedelta(days=1)) if bom else None,
            "tags": [{"name": t} for t in tags]}


def finding(comp, vuln_id, severity, *, vector=None, kev=False, alias=None, ghsa=None, state=None, suppressed=False, days=30):
    return {"component": {"uuid": f"c-{comp}", "name": comp, "group": "org.example", "version": "1.0", "purl": f"pkg:maven/org.example/{comp}@1.0",
                          "latestVersion": "2.0"},
            "vulnerability": {"uuid": f"v-{vuln_id}", "vulnId": vuln_id, "source": "NVD" if vuln_id.startswith("CVE") else "GITHUB",
                              "title": f"faille {vuln_id}", "severity": severity, "cvssV3Vector": vector, "isKev": kev, "epssScore": 0.01,
                              "aliases": [{"cveId": alias}] if alias else [{"cveId": vuln_id, "ghsaId": ghsa}] if ghsa else []},
            "analysis": {"state": state, "isSuppressed": suppressed}, "attribution": {"attributedOn": ms(NOW - timedelta(days=days))}}


U = lambda n: f"00000000-0000-0000-0000-{n:012d}"
PROD, TEST, PORTAIL = U(1), U(2), U(3)
# DT mirrors GitLab (groups, then one project per path and version); the GitOps template builds one project per delivered version,
# tagged version-livree, whose components are the chosen brick versions (named and versioned as their own DT project) and their
# dependencies. « team-a/app » 1.0 is delivered nowhere; « mystery » is a brick of no GitLab path; « team-ab/other » is in no delivery.
BRICKS = [brick("b-app-12", "team-a/app", "1.2"), brick("b-lib", "team-a/sub/lib", "3.0", bom=False, tags=("deploiement-par-tag",)),
          brick("b-x", "mystery", "9"), brick("b-app-13", "team-a/app", "1.3"), brick("b-app-11", "team-a/app", "1.1")]
# The components of each delivered version: its bricks, then dependencies that are no DT project (ignored).
CONTENTS = {PROD: ["b-app-12", "b-lib", "b-x"], TEST: ["b-app-13"], PORTAIL: ["b-app-11"]}
DELIVERED = ("version-livree",)
PROJECTS = [brick(PROD, "CMS", "5.2.0", tags=DELIVERED), brick(TEST, "CMS", "5.3.0-rc", tags=DELIVERED), brick(PORTAIL, "Portail", "1.0", tags=DELIVERED),
            brick("g-team-a", "team-a", None, bom=False), brick("b-app-10", "team-a/app", "1.0"), brick("b-other", "team-ab/other", "2.0"), *BRICKS]

FINDINGS = {
    "b-app-12": [finding("log4j-core", "CVE-2021-44228", "CRITICAL", vector=RCE, kev=True, ghsa="GHSA-jfh8-c2jp-5v3q", days=400),
                 finding("jackson", "GHSA-aaaa-bbbb-cccc", "MEDIUM", alias="CVE-2099-0001"),
                 finding("netty", "CVE-2099-0002", "HIGH", state="NOT_AFFECTED", suppressed=True),
                 finding("snappy", "CVE-2099-0003", "HIGH", state="EXPLOITABLE", suppressed=True)],
    "b-app-13": [finding("commons-text", "CVE-2099-0004", "LOW")],
    "b-app-11": [finding("log4j-core", "CVE-2021-44228", "CRITICAL", vector=RCE, kev=True, ghsa="GHSA-jfh8-c2jp-5v3q", days=400), finding("xstream", "CVE-2099-0005", "MEDIUM")],
    "b-x": [finding("secret-lib", "CVE-2099-0009", "CRITICAL")],
    "b-other": [finding("guava", "CVE-2099-0008", "MEDIUM")],
}
TRAILS = {"v-CVE-2099-0002": {"analysisState": "NOT_AFFECTED", "analysisJustification": "CODE_NOT_REACHABLE", "analysisResponse": "NOT_SET",
                              "analysisDetails": "classe jamais chargée", "isSuppressed": True, "analysisComments": [{"timestamp": ms(NOW - timedelta(days=3))}]},
          "v-CVE-2099-0003": {"analysisState": "EXPLOITABLE", "analysisResponse": "WILL_NOT_FIX", "analysisDetails": "risque accepté, expire 2026-01-01",
                              "isSuppressed": True, "analysisComments": [{"timestamp": ms(NOW - timedelta(days=200))}]}}
SOURCES = {"nvd": {"status": "COMPLETED", "completed_at": ms(NOW - timedelta(days=5))}, "github": {"status": "COMPLETED", "completed_at": ms(NOW)},
           "osv": {"status": "FAILED", "completed_at": ms(NOW), "failure_reason": "miroir injoignable"}}   # never completed: no date, stale


NVD_LOG4J = {"vulnId": "CVE-2021-44228", "source": "NVD", "description": "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP.",
             "published": ms(datetime(2021, 12, 10, tzinfo=UTC)), "cwes": [{"cweId": 917, "name": "Expression Language Injection"}],
             "references": "* [https://logging.apache.org/log4j/2.x/security.html](https://logging.apache.org/log4j/2.x/security.html)\n* [https://x.test/a](https://x.test/a)\n"}


# DT's GitHub advisory: its affected components give the version that fixes each package line (an npm line DT also lists is ignored).
GHSA_LOG4J = {"vulnId": "GHSA-jfh8-c2jp-5v3q", "source": "GITHUB", "affectedComponents": [
    {"identityType": "PURL", "identity": "pkg:maven/org.example/log4j-core", "versionType": "RANGE", "versionStartIncluding": "0.9", "versionEndExcluding": "1.5"},
    {"identityType": "CPE", "identity": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "versionType": "RANGE", "versionEndExcluding": "9"}]}
ASKED: list[str] = []


def fake_dt(findings=FINDINGS):
    def handle(req: httpx.Request) -> httpx.Response:
        assert req.headers["X-Api-Key"] == "k"
        path, q = req.url.path, req.url.params
        page = lambda items: httpx.Response(200, json=items if q.get("pageNumber") == "1" else [])
        if path == "/api/v1/project":
            return page(PROJECTS)
        if path.startswith("/api/v1/component/project/"):
            u = path.rsplit("/", 1)[1]
            if u in CONTENTS:
                # A brick written group + name, as a merge tool may split a path; a dependency that is no DT project.
                bricks = [next(p for p in PROJECTS if p["uuid"] == b) for b in CONTENTS[u]]
                return page([{"uuid": f"cmp-{b['uuid']}", "group": b["name"].rsplit("/", 1)[0] if b["name"] == "team-a/sub/lib" else None,
                              "name": b["name"].rsplit("/", 1)[-1] if b["name"] == "team-a/sub/lib" else b["name"], "version": b["version"],
                              "purl": None} for b in bricks] + [{"uuid": "cmp-dep", "name": "jackson-databind", "version": "2.17.0", "purl": "pkg:maven/x/y@1"}])
            return page([{"uuid": "c1", "purl": "pkg:maven/a/b@1"}, {"uuid": "c2", "purl": None if u == "b-app-12" else "pkg:npm/x@1"}])
        if path.startswith("/api/v1/finding/project/"):
            return page(findings[path.rsplit("/", 1)[1]])
        if path == "/api/v1/analysis":
            return httpx.Response(200, json=TRAILS[q["vulnerability"]]) if q["vulnerability"] in TRAILS else httpx.Response(404)
        if path == "/api/v1/vulnerability/source/NVD/vuln/CVE-2021-44228":
            return httpx.Response(200, json=NVD_LOG4J)
        if path.startswith("/api/v1/vulnerability/source/GITHUB/vuln/"):
            ASKED.append(path.rsplit("/", 1)[1])
            return httpx.Response(404)
        if path.startswith("/api/v1/vulnerability/source/OSV/vuln/"):
            # Only DT's OSV mirror holds the advisory here: read there once GitHub's says 404.
            return httpx.Response(200, json=GHSA_LOG4J) if path.endswith("GHSA-jfh8-c2jp-5v3q") else httpx.Response(404)
        if path.startswith("/api/v2/vuln-data-sources/"):
            name = path.split("/")[4]
            return httpx.Response(200, json=SOURCES[name]) if name in SOURCES else httpx.Response(404)
        return httpx.Response(404)
    return httpx.AsyncClient(base_url="https://dt.test/api", headers={"X-Api-Key": "k"}, transport=httpx.MockTransport(handle))


async def setup(database_url, findings=FINDINGS):
    from periskope_db import vulns
    from periskope_scheduler import dtrack
    pool = await connect(database_url)
    app = await pool.fetchval("SELECT id FROM projects WHERE path = 'team-a/app'")
    # GitLab's own report of the project: its dependency finding is replaced by DT's, its SAST one stays.
    await pool.execute("UPDATE project_state SET vuln_findings = $2, vulns = $3 WHERE project_id = $1", app, [
        {"key": "CVE-2021-44228", "cve": True, "severity": "critical", "title": "log4j", "type": "dependency_scanning", "detected_at": "2021-12-10T00:00:00Z"},
        {"key": "Injection SQL", "cve": False, "severity": "high", "title": "Injection SQL", "type": "sast", "detected_at": NOW.isoformat()}],
        {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0, "unknown": 0})
    async with fake_dt(findings) as dt:
        done = await dtrack.sync_one(pool, dt, "gl")
    await vulns.ledger(pool)
    await pool.close()
    return done


@pytest.fixture
def dt_env(client, database_url, monkeypatch, tmp_path):  # noqa: F811
    monkeypatch.setenv("PERISKOPE_DT_URL", "https://dt.test")
    # The instance registry, as the chart mounts it: no « Corriger dans GitLab » here.
    (tmp_path / "instances.json").write_text('[{"slug": "gl", "name": "GitLab", "url": "https://gitlab.test", "tracked_namespaces": ["team-a"]}]')
    monkeypatch.setenv("PERISKOPE_INSTANCES_FILE", str(tmp_path / "instances.json"))
    monkeypatch.setenv("PERISKOPE_DT_INSTANCE", "gl")

    async def states():
        pool = await connect(database_url)
        await pool.execute("INSERT INTO project_state (project_id) SELECT id FROM projects ON CONFLICT DO NOTHING")
        await pool.execute("TRUNCATE dt_projects, dt_state, dt_sources, dt_collections, dt_members, vuln_ledger, alerts_sent, vuln_feeds CASCADE")
        await pool.close()
    asyncio.run(states())
    return client


def test_trees_merge_and_access(dt_env, database_url):
    api = dt_env
    # Delivered versions and the group are not bricks; only the versions that run are read: the delivered bricks with an SBOM, and other's latest.
    assert asyncio.run(setup(database_url)) == {"deliveries": 3, "projects": 7, "read": 5}
    api.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}))

    # One list: GitLab's SAST finding plus DT's open findings of the running bricks; GitLab's log4j copy is gone, not counted twice.
    items = {v["key"]: v for v in api.get("/api/v1/vulnerabilities?instance=gl").json()["items"]}
    assert set(items) == {"CVE-2021-44228", "CVE-2099-0001", "CVE-2099-0004", "CVE-2099-0005", "Injection SQL"}
    assert items["CVE-2021-44228"]["projects"] == 1 and items["CVE-2021-44228"]["kev"] is True   # KEV from DT, no Periskope feed
    # SSVC: exploited and delivered (prod) → Immédiat; low, delivered → Planifié; a GHSA is keyed by its CVE alias.
    assert items["CVE-2021-44228"]["response"] == "immediate" and items["CVE-2099-0004"]["response"] == "scheduled"
    assert items["CVE-2099-0005"]["response"] == "scheduled"   # 1.1 is delivered in Portail; medium, not automatable
    assert next(iter(items)) == "CVE-2021-44228" and items["CVE-2021-44228"]["overdue"] == 1
    # The severity is filtered by the API, over every CVE and not over the 1 000 first.
    assert [v["key"] for v in api.get("/api/v1/vulnerabilities?instance=gl&severity=low").json()["items"]] == ["CVE-2099-0004"]
    where = api.get("/api/v1/vulnerabilities/projects?key=CVE-2021-44228").json()[0]
    assert where["type"] == "dependency_track" and sorted(where["trees"]) == ["CMS 5.2.0", "Portail 1.0"]
    summary = api.get("/api/v1/projects/summary?instance=gl").json()
    assert summary["vulns"]["by_response"]["immediate"] == 1 and set(summary["vulns"]["sla_hours"]) == {"immediate", "out_of_cycle", "scheduled"}
    assert {s["name"] for s in summary["sources"]} >= {"NVD", "GITHUB"}
    project = api.get("/api/v1/projects/gl/team-a/app").json()
    assert {(b["tree"], b["version"]) for b in project["dt"]} == {("CMS 5.2.0", "1.2"), ("CMS 5.3.0-rc", "1.3"), ("Portail 1.0", "1.1")}

    # DT's work: lib runs without SBOM and by tag; app has one component without purl.
    work = api.get("/api/v1/dt/work").json()
    assert [(w["path"], w["name"]) for w in work["no_sbom"]] == [("team-a/sub/lib", "team-a/sub/lib")] and len(work["by_tag"]) == 1
    assert [(w["name"], w["no_purl"]) for w in work["no_purl"]] == [("team-a/app", 1)]
    assert work["expired_exceptions"] == 1 and sorted(s["name"] for s in work["stale_sources"]) == ["NVD", "OSV"]

    # Versions, a comparison, a CVE's sheet: alice never sees « mystery », a brick no project of hers matches.
    trees = api.get("/api/v1/dt/versions").json()
    assert [t["name"] for t in trees] == ["Portail 1.0", "CMS 5.3.0-rc", "CMS 5.2.0"] and trees[2]["bricks"] == 2 and trees[2]["env"] is None
    prod = api.get(f"/api/v1/dt/versions/{PROD}").json()
    assert {b["name"] for b in prod["bricks"]} == {"team-a/app", "team-a/sub/lib"} and "CVE-2099-0009" not in {f["key"] for f in prod["findings"]}
    diff = api.get(f"/api/v1/dt/compare?a={PORTAIL}&b={PROD}").json()
    assert [f["key"] for f in diff["only_a"]] == ["CVE-2099-0005"] and [f["key"] for f in diff["both"]] == ["CVE-2021-44228"]
    assert {(b["name"], b["a"], b["b"]) for b in diff["bricks"]} == {("team-a/app", "1.1", "1.2"), ("team-a/sub/lib", None, "3.0")}
    sheet = api.get("/api/v1/dt/cve/CVE-2021-44228").json()
    assert {(p["tree"], p["version"], p["response"]) for p in sheet["places"]} == {("CMS 5.2.0", "1.2", "immediate"), ("Portail 1.0", "1.1", "immediate")}
    assert [(f["tree"], f["version"]) for f in sheet["fixed_in"]] == [("CMS 5.3.0-rc", "1.3")]   # already updated there
    assert [(row["path"], row["closed_at"]) for row in sheet["ledger"]] == [("team-a/app", None)]
    exc = api.get("/api/v1/dt/exceptions").json()
    assert [(e["key"], e["expired"], e["expires_on"]) for e in exc["exceptions"]] == [("CVE-2099-0003", True, "2026-01-01")]
    assert [(e["key"], e["justification"]) for e in exc["not_concerned"]] == [("CVE-2099-0002", "CODE_NOT_REACHABLE")]
    # Quick wins: one update per component version, the exploited CVE first; exceptions, VEX and mystery's brick left out. The GitHub
    # advisory DT names, read from DT's own GitHub mirror, gives the version that fixes it; without one, the latest release is the target.
    from periskope_scheduler import dtrack

    async def read_advisories():
        pool = await connect(database_url)
        await pool.execute("DELETE FROM vuln_osv")
        ASKED.clear()
        async with fake_dt() as dt:
            out = await dtrack.advisories(pool, dt, "gl"), await dtrack.advisories(pool, dt, "gl")
        await pool.close()
        return out
    # jackson's advisory is unknown to DT: an answer as well, not asked again within the week.
    assert asyncio.run(read_advisories()) == ({"read": 2, "failed": 0}, {"read": 0, "failed": 0})
    assert ASKED == ["GHSA-aaaa-bbbb-cccc", "GHSA-jfh8-c2jp-5v3q"]
    wins = api.get("/api/v1/dt/quickwins").json()
    assert [(w["component"], w["version"], w["latest"], w["target"], w["cves"], w["fixed"], w["exploited"]) for w in wins] == [
        ("org.example:log4j-core", "1.0", "2.0", "1.5", 1, 1, 1), ("org.example:jackson", "1.0", "2.0", None, 1, 0, 0),
        ("org.example:xstream", "1.0", "2.0", None, 1, 0, 0), ("org.example:commons-text", "1.0", "2.0", None, 1, 0, 0)]
    assert wins[0]["keys"] == [{"key": "CVE-2021-44228", "severity": "critical", "exploited": True, "fix": "fixed", "fixed_in": "1.5", "gone": True}]
    # How urgent it is where it runs comes from the ledger; no issue yet, and no « Corriger dans GitLab » on this workspace to open one.
    where = wins[0]["projects"]
    assert [(p["path"], p["key"], p["response"], p["issue"], p["can_issue"]) for p in where] == [("team-a/app", "CVE-2021-44228", "immediate", None, False)]
    assert wins[0]["response"] == "immediate" and wins[0]["deadline_at"] and where[0]["deadline_at"] and wins[0]["major"] is False and wins[0]["beyond"] is None
    assert [w["response"] for w in wins] == ["immediate", "scheduled", "scheduled", "scheduled"]
    # The commands of the update, for each tool of its registry; none while the fix is not known.
    assert [t["tool"] for t in wins[0]["recipe"]["tools"]] == ["Maven", "Gradle"] and "-DdepVersion=1.5" in wins[0]["recipe"]["tools"][0]["cases"][0]["code"]
    assert wins[1]["recipe"] is None
    # One project's, one CVE's; another project's CVE gives nothing, and a misspelt filter is refused.
    of = lambda qs: [w["component"] for w in api.get(f"/api/v1/dt/quickwins?{qs}").json()]
    assert of("instance=gl&project=team-a/app") == [w["component"] for w in wins] and of("instance=gl&project=team-a/sub/lib") == []
    assert of("key=CVE-2099-0005") == ["org.example:xstream"] and of("key=CVE-2099-0009") == [] and api.get("/api/v1/dt/quickwins?cve=x").status_code == 422
    # The CVE sheet names the same update for each place: 1.0 → 1.5, within the major version.
    assert {(p["component_version"], p["fix"], p["fixed_in"], p["major"]) for p in api.get("/api/v1/dt/cve/CVE-2021-44228").json()["places"]} == {("1.0", "fixed", "1.5", False)}

    # Another team: nothing of team-a, not even that a version holds a CVE; its own project, in no aggregate, counts its latest SBOM.
    api.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "bob", namespaces=frozenset({("gl", "team-ab")}))
    assert api.get("/api/v1/dt/versions").json() == [] and api.get("/api/v1/dt/cve/CVE-2021-44228").status_code == 404
    assert api.get(f"/api/v1/dt/versions/{PROD}").status_code == 404 and api.get("/api/v1/dt/exceptions").json()["exceptions"] == []
    assert api.get("/api/v1/dt/work").json()["no_sbom"] == []
    assert [w["component"] for w in api.get("/api/v1/dt/quickwins").json()] == ["org.example:guava"]
    other = api.get("/api/v1/vulnerabilities/projects?key=CVE-2099-0008").json()
    assert [(w["path"], w["trees"], w["envs"]) for w in other] == [("team-ab/other", ["Dependency-Track (hors version livrée)"], [])]
    assert [p["tree"] for p in api.get("/api/v1/dt/cve/CVE-2099-0008").json()["places"]] == ["Dependency-Track (hors version livrée)"]
    api.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    assert {b["name"] for b in api.get(f"/api/v1/dt/versions/{PROD}").json()["bricks"]} == {"team-a/app", "team-a/sub/lib", "mystery"}


def test_each_workspace_keeps_its_own_dependency_track(dt_env, database_url):
    """The sync of one workspace's DT leaves what another workspace's DT holds."""
    from periskope_scheduler import dtrack
    asyncio.run(setup(database_url))

    async def other_then_again():
        pool = await connect(database_url)
        await pool.execute("INSERT INTO dt_collections (uuid, name, active, instance) VALUES ('o-tree', 'Autre', true, 'gl-2')")
        await pool.execute("INSERT INTO dt_projects (uuid, name, active, instance) VALUES ('o-brick', 'autre/brique', true, 'gl-2')")
        await pool.execute("INSERT INTO dt_findings (project, component, vuln, key, cve, severity) VALUES ('o-brick', 'c', 'v', 'CVE-2099-1', true, 'high')")
        async with fake_dt(FINDINGS) as dt:
            await dtrack.sync_one(pool, dt, "gl")
        kept = [await pool.fetchval(f"SELECT count(*) FROM {t} WHERE {c}") for t, c in
                (("dt_collections", "instance = 'gl-2'"), ("dt_projects", "instance = 'gl-2'"), ("dt_findings", "project = 'o-brick'"))]
        mine = await pool.fetchval("SELECT count(*) FROM dt_projects WHERE instance = 'gl'")
        await pool.close()
        return kept, mine
    kept, mine = asyncio.run(other_then_again())
    assert kept == [1, 1, 1] and mine == 7


def test_a_retired_version_counts_the_same_everywhere(dt_env, database_url, monkeypatch):
    """CMS 5.2.0 marked inactive in DT: its lapsed exception leaves the work items, the exceptions and the indicators alike.
    A brick marked inactive: the list of versions no longer counts its findings, as the version page does not show them."""
    monkeypatch.setitem(globals(), "PROJECTS", [p | {"active": False} if p["uuid"] == PROD else p for p in PROJECTS])
    monkeypatch.setitem(globals(), "PROJECTS", [p | {"active": False} if p["uuid"] == "b-app-13" else p for p in PROJECTS])   # 1.3 withdrawn
    asyncio.run(setup(database_url))
    api = dt_env
    api.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    assert api.get("/api/v1/dt/work").json()["expired_exceptions"] == 0
    assert api.get("/api/v1/dt/exceptions").json()["exceptions"] == []
    assert api.get("/api/v1/indicators").json()["exceptions"] == {"active": 0, "expired": 0}
    # The list announces what the version page shows.
    listed = {t["uuid"]: t["open"] for t in api.get("/api/v1/dt/versions").json()}
    assert listed[TEST] == 0 and all(listed[u] == len(api.get(f"/api/v1/dt/versions/{u}").json()["findings"]) for u in listed)



def test_an_update_counts_a_project_once():
    """Two images of one project carry the dependency: one line, its most urgent CVE, one issue to open."""
    from periskope_api.dtrack import carriers

    january, february = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 2, 1, tzinfo=UTC)
    row = {"instance": "gl", "path": "team-a/app", "brick": "app-back", "rank": 2, "deadline_at": february, "key": "CVE-2", "iid": None, "url": None}
    issue = {"iid": 3, "url": "u", "state": "opened", "assignees": ["carol"], "mrs": 0}
    alone = {**row, "instance": None, "path": None, "rank": None, "deadline_at": None}
    rows = [{**alone, "brick": "outil"}, row, {**row, "brick": "app-front", "rank": 1, "deadline_at": january, "key": "CVE-1", **issue}, {**alone, "brick": "autre"}]
    lines = carriers(rows, {"CVE-1", "CVE-2"}, {"gl"})
    assert [(p["path"], p["key"], p["response"], p["deadline_at"], p["issue"], p["can_issue"]) for p in lines] == [
        ("team-a/app", "CVE-1", "immediate", january, issue, True), (None, "CVE-2", None, None, None, False), (None, "CVE-2", None, None, None, False)]
    # The update leaves CVE-1: the issue to open is about the other one, and CVE-1's own is not this update's.
    left = carriers(rows, {"CVE-2"}, set())[0]
    assert (left["key"], left["response"], left["issue"], left["can_issue"]) == ("CVE-2", "immediate", None, False)


def test_the_update_and_what_it_removes():
    from periskope_api.dtrack import plan
    from periskope_core.recipes import recipe

    purl = "pkg:maven/org.springframework/spring-web@5.3.30"

    def advisory(*ranges):
        """(introduced, fixed), (introduced, None) without a fix, (introduced, "<=x") when it only says where the flaw ends."""
        end = lambda v: [] if v is None else [{"last_affected": v[2:]}] if v.startswith("<=") else [{"fixed": v}]
        return [{"package": {"ecosystem": "Maven", "name": "org.springframework:spring-web"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": a}, *end(b)]} for a, b in ranges]}]

    def of(osv, key=None, **found):
        w = plan(osv, purl, "5.3.30", [{"key": k, "severity": "high", "exploited": False, "ghsa": g} for k, g in found.items()], key)
        return (w["target"], w["beyond"], w["fixed"]), {k["key"]: (k["fix"], k["gone"]) for k in w["keys"]}
    near, far = advisory(("5.3.0", "5.3.32"), ("6.0.0", "6.0.17")), advisory(("0", "6.0.0"))
    # Today's update leaves A, which asks for the major one; asked about A, the answer is the version that removes it, and B with it.
    assert of({"n": near, "f": far}, A=["f"], B=["n"]) == (("5.3.32", "6.0.17", 1), {"A": ("fixed", False), "B": ("fixed", True)})
    assert of({"n": near, "f": far}, "A", A=["f"], B=["n"]) == (("6.0.17", None, 2), {"A": ("fixed", True), "B": ("fixed", True)})
    # An advisory that only says where the flaw ends: removed once past it, still there before.
    assert of({"n": near, "e": advisory(("0", "<=5.3.31"))}, A=["e"], B=["n"])[1] == {"A": ("fixed", True), "B": ("fixed", True)}
    assert of({"n": near, "e": advisory(("0", "<=5.3.40"))}, A=["e"], B=["n"])[1] == {"A": ("unknown", False), "B": ("fixed", True)}
    # Two advisories on one CVE, one without a fix: no version removes it, so there is no update and no command, never an error.
    assert of({"n": near, "x": advisory(("0", None))}, A=["n", "x"]) == ((None, None, 0), {"A": ("no_fix", False)})
    assert recipe(purl, "org.springframework:spring-web", "5.3.30", "5.3.32", []) is None
    # The NVD and GitHub both have it: one CVE, the worst of both severities.
    twice = [{"key": "A", "severity": s, "exploited": e, "ghsa": g} for s, e, g in (("medium", False, None), ("critical", True, ["n"]))]
    assert [(k["key"], k["severity"], k["exploited"], k["gone"]) for k in plan({"n": near}, purl, "5.3.30", twice)["keys"]] == [("A", "critical", True, True)]


def test_a_brick_in_several_delivered_versions(dt_env, database_url, monkeypatch):
    """team-a/app 1.2 delivered in CMS 5.2.0 and in Portail 1.0: one DT project, two delivered versions, its findings read once and
    counted once, shown in each version and on the CVE sheet once per version."""
    monkeypatch.setitem(CONTENTS, PORTAIL, ["b-app-11", "b-app-12"])
    assert asyncio.run(setup(database_url)) == {"deliveries": 3, "projects": 7, "read": 5}
    api = dt_env
    api.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    for tree in (PROD, PORTAIL):
        assert "1.2" in {b["version"] for b in api.get(f"/api/v1/dt/versions/{tree}").json()["bricks"] if b["name"] == "team-a/app"}
    places = api.get("/api/v1/dt/cve/CVE-2099-0003").json()["places"]
    assert sorted(p["tree"] for p in places) == ["CMS 5.2.0", "Portail 1.0"]
    exc = api.get("/api/v1/dt/exceptions").json()["exceptions"]
    assert [(e["key"], e["tree"]) for e in exc] == [("CVE-2099-0003", "CMS 5.2.0, Portail 1.0")]
    assert api.get("/api/v1/dt/work").json()["expired_exceptions"] == 1
    assert api.get("/api/v1/indicators").json()["sbom"] == {"bricks": 5, "with_sbom": 4}
    where = api.get("/api/v1/vulnerabilities/projects?key=CVE-2021-44228").json()[0]
    assert sorted(where["trees"]) == ["CMS 5.2.0", "Portail 1.0"]


def test_ledger_indicators_and_alerts(dt_env, database_url, monkeypatch, tmp_path):
    import respx
    from periskope_db import vulns
    from periskope_scheduler import app as scheduler
    from periskope_scheduler import dtrack

    api = dt_env
    asyncio.run(setup(database_url))
    # Fixed in the next prod version: log4j leaves every running brick, its ledger row closes.
    fixed = {**FINDINGS, "b-app-12": FINDINGS["b-app-12"][1:], "b-app-11": FINDINGS["b-app-11"][1:]}

    async def fix():
        pool = await connect(database_url)
        async with fake_dt(fixed) as dt:
            await dtrack.sync_one(pool, dt, "gl")
        done = await vulns.ledger(pool)
        rows = await pool.fetch("SELECT key, priority, response, closed_at FROM vuln_ledger ORDER BY key")
        await pool.close()
        return done, rows
    done, rows = asyncio.run(fix())
    assert done["closed"] == 1 and [(r["key"], r["closed_at"] is not None) for r in rows if r["key"] == "CVE-2021-44228"] == [("CVE-2021-44228", True)]
    api.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    ind = api.get("/api/v1/indicators?months=3").json()
    this = ind["months"][-1]
    # Detected 400 days ago, fixed today: a CVE to fix « Immédiat » (Log4Shell, exploited, in prod) fixed late, open 400 days.
    assert [(r["key"], r["response"]) for r in rows if r["key"] == "CVE-2021-44228"] == [("CVE-2021-44228", "immediate")]
    assert (this["immediate_fixed"], this["immediate_on_time"]) == (1, 0) and this["days"]["immediate"] == pytest.approx(400, abs=1)
    # The project shows it as corrected, and says it was late; it leaves the updates to make.
    closed = lambda: [(c["key"], c["on_time"]) for c in api.get("/api/v1/projects/gl/team-a/app").json()["closed"]]
    assert closed() == [("CVE-2021-44228", False)] and "org.example:log4j-core" not in [w["component"] for w in api.get("/api/v1/dt/quickwins").json()]

    # Back an hour later: nothing was fixed, whatever the ledger closed meanwhile.
    async def ledger(sql):
        pool = await connect(database_url)
        await pool.execute(sql)
        await pool.close()
    asyncio.run(ledger("INSERT INTO vuln_ledger (project_id, key, opened_at, priority, response, deadline_at)"
                       " SELECT project_id, key, closed_at + interval '1 hour', priority, response, deadline_at FROM vuln_ledger WHERE key = 'CVE-2021-44228'"))
    this = api.get("/api/v1/indicators?months=3").json()["months"][-1]
    assert (this["immediate_fixed"], this["days"]["immediate"]) == (0, None) and closed() == []
    asyncio.run(ledger("DELETE FROM vuln_ledger WHERE key = 'CVE-2021-44228' AND closed_at IS NULL"))
    # Closed because the risk was accepted, while the version that runs still carries it: not a fix either.
    assert closed() != []
    asyncio.run(ledger("UPDATE vuln_ledger SET closed_at = NULL WHERE key = 'CVE-2021-44228'; INSERT INTO dt_findings (project, component, vuln, key, cve, severity, suppressed)"
                       " VALUES ('b-app-12', 'c', 'v', 'CVE-2021-44228', true, 'critical', true)"))

    async def close():
        pool = await connect(database_url)
        await vulns.ledger(pool)
        await pool.close()
    asyncio.run(close())
    assert api.get("/api/v1/indicators?months=3").json()["months"][-1]["immediate_fixed"] == 0 and closed() == []
    asyncio.run(ledger("DELETE FROM dt_findings WHERE vuln = 'v' AND component = 'c'"))
    assert ind["sbom"] == {"bricks": 5, "with_sbom": 4} and ind["exceptions"] == {"active": 0, "expired": 1}   # every delivered brick; lib has none

    # Alerts: each new critical (here the DT critical of « mystery » has no project) once, the stale NVD mirror once a day.
    (tmp_path / "periskope-alerts").mkdir()
    (tmp_path / "periskope-alerts" / "url").write_text("https://chat.test/hooks/x")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))

    async def alerts():
        pool = await connect(database_url)
        await pool.execute("INSERT INTO vuln_ledger (project_id, key, opened_at, priority, response, deadline_at)"
                           " SELECT id, 'CVE-2099-7777', now(), 'critical', 'immediate', now() + interval '7 days' FROM projects WHERE path = 'team-a/app'")
        scheduler.state["db"] = pool
        with respx.mock:
            hook = respx.post("https://chat.test/hooks/x").mock(return_value=httpx.Response(200))
            await scheduler.alerts()
            await scheduler.alerts()
        await pool.close()
        return [c.request.content.decode() for c in hook.calls]
    sent = asyncio.run(alerts())
    assert len(sent) == 3   # second pass sends nothing again
    assert any("CVE-2099-7777" in s and "team-a/app" in s and "aucun référent" in s for s in sent)
    assert all(any(name in s and "plus à jour" in s for s in sent) for name in ("NVD", "OSV"))   # late, and never completed
    assert os.environ["PERISKOPE_DT_URL"] == "https://dt.test"


def test_checks_read_the_stored_trees_and_ledger(dt_env, database_url, tmp_path):
    """The checks without a source of their own judge what the collector loads for them: the project's bricks in the delivered versions and its ledger."""
    from fake_gitlab import context, good
    from periskope_checks import REGISTRY, run_all
    from periskope_collector.analysis import tracking
    from periskope_core.models import CheckStatus

    async def scenario():
        await setup(database_url)
        pool = await connect(database_url)
        app = await pool.fetchval("SELECT id FROM projects WHERE path = 'team-a/app'")
        loaded = await tracking(pool, "gl", app), await tracking(pool, "another-gitlab", app)
        await pool.close()
        ids = [i for i in REGISTRY if i.startswith(("dt.", "ledger."))]
        return [{i: o.status for i, o in (await run_all(context(good() | {"tracking": t}, tmp_path), ids)).items()} for t in loaded]
    here, elsewhere = asyncio.run(scenario())
    # 1.1, 1.2 and 1.3 are delivered with their SBOM, by digest (DT cannot say whether they went through test); log4j is long past its deadline.
    assert here == {"dt.sca": CheckStatus.PASS, "dt.prod_component": CheckStatus.PASS, "dt.prod_artifact": CheckStatus.PASS,
                    "dt.prod_dependencies": CheckStatus.PASS, "dt.same_artifact": CheckStatus.UNKNOWN,
                    "ledger.sla": CheckStatus.FAIL, "ledger.fix_rate": CheckStatus.PASS,
                    # Nothing critical or high fixed in the last 90 days: no target to hold.
                    "ledger.kpi_targets": CheckStatus.NOT_APPLICABLE}
    # Dependency-Track follows no project of that instance: not measured, never a failure.
    assert {elsewhere[i] for i in ("dt.prod_component", "dt.prod_artifact", "dt.prod_dependencies", "dt.same_artifact")} == {CheckStatus.UNKNOWN}


def test_the_cve_sheet_carries_dt_nvd_record(dt_env, database_url):
    """Without Internet, the sheet describes the CVE from DT's NVD mirror; a CVE DT's NVD does not know is an answer, not asked again."""
    from periskope_scheduler import dtrack
    asyncio.run(setup(database_url))

    async def read():
        pool = await connect(database_url)
        await pool.execute("DELETE FROM vuln_nvd")
        async with fake_dt() as dt:
            out = await dtrack.nvd(pool, dt, "gl"), await dtrack.nvd(pool, dt, "gl")
        await pool.close()
        return out
    first, again = asyncio.run(read())
    assert first["failed"] == 0 and first["read"] >= 2 and again == {"read": 0, "failed": 0}
    api = dt_env
    api.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}))
    assert api.get("/api/v1/dt/cve/CVE-2021-44228").json()["nvd"] == {
        "description": NVD_LOG4J["description"], "published": "2021-12-10T00:00:00+00:00", "updated": None,
        "cwes": [{"id": "CWE-917", "name": "Expression Language Injection"}],
        "references": ["https://logging.apache.org/log4j/2.x/security.html", "https://x.test/a"]}
    assert api.get("/api/v1/dt/cve/CVE-2099-0004").json()["nvd"] is None
