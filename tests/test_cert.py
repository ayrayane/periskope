"""A CVE in our context: each source's score and contested ones, dev-only dependencies, environment profiles and environmental CVSS,
the CERT's decisions (proposal, floor, lapse, queue), the ransomware case, the EPSS peak and the CERT-FR feed."""
import asyncio
import json
import os
import sys
from datetime import datetime, timedelta

import pytest
from periskope_db import Viewer, connect, decisions, environment, vulns

sys.path.insert(0, os.path.dirname(__file__))
from test_dtrack import FINDINGS as DT_FINDINGS
from test_dtrack import dt_env, finding, setup  # noqa: F401 (fixtures)
from test_integration import client, db  # noqa: F401 (fixtures)

CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"     # 9.8
WEAK = "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N"          # 3.7: GitHub's reading of the same CVE
AVAILABILITY = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"   # 7.5


def scoped(f, scope):
    f["component"]["scope"] = scope
    return f


FINDINGS = {**{k: [] for k in DT_FINDINGS}, "b-app-12": [
    # NVD and GitHub disagree on it by more than 2 points.
    finding("lib", "CVE-2099-1001", "CRITICAL", vector=CRITICAL),
    finding("lib", "GHSA-1001-1001-1001", "LOW", vector=WEAK, alias="CVE-2099-1001"),
    # A test dependency (CycloneDX scope « optional »): it does not run.
    scoped(finding("junit-helper", "CVE-2099-1002", "HIGH", vector=AVAILABILITY), "OPTIONAL"),
], "b-other": [
    # The same CVE in another team's project (team-ab/other), as NVD alone scores it there.
    finding("lib", "CVE-2099-1001", "CRITICAL", vector=CRITICAL),
]}
CERT = Viewer("s-cert", "cyber", reads_all=True, cert=True)


@pytest.fixture
def ctx(dt_env, database_url):  # noqa: F811
    async def clean():
        pool = await connect(database_url)
        await pool.execute("TRUNCATE cert_decisions, vuln_env, env_assignments, vuln_certfr, vuln_epss_peak, vuln_kev, vuln_epss")
        await pool.execute("DELETE FROM env_profiles WHERE NOT is_default")
        await pool.close()
    asyncio.run(clean())
    asyncio.run(setup(database_url, FINDINGS))
    asyncio.run(rescore(database_url))
    return dt_env


async def rescore(database_url):
    pool = await connect(database_url)
    await environment.refresh(pool)
    await pool.close()


async def sql(database_url, query, *args):
    pool = await connect(database_url)
    try:
        return await pool.fetchval(query, *args)
    finally:
        await pool.close()


def where(api, key):
    return {p["path"]: p for p in api.get("/api/v1/vulnerabilities/projects", params={"key": key}).json()}


def test_sources_contested_and_dev_only(ctx):
    api = ctx
    api.who["v"] = CERT
    assert [x["key"] for x in api.get("/api/v1/vulnerabilities", params={"contested": "true"}).json()["items"]] == ["CVE-2099-1001"]
    context = api.get("/api/v1/cves/CVE-2099-1001/context").json()
    assert context["contested"] and [(s["source"], s["score"]) for s in context["sources"]] == [("NVD", 9.8), ("GITHUB", 3.7)]
    # The working vector is the highest scored: prudent until the CERT arbitrates.
    app = where(api, "CVE-2099-1001")["team-a/app"]
    assert app["base_score"] == 9.8 and app["env_severity"] == "critical"
    # Prod, attackable from the network without privilege: « out of cycle » for a high; a test dependency goes one step down.
    lib = where(api, "CVE-2099-1002")["team-a/app"]
    assert lib["dev_only"] and lib["response"] == "scheduled"


def test_profiles_rescore_in_our_environment(ctx, database_url):
    api = ctx
    api.who["v"] = Viewer("s-alice", "alice", namespaces=frozenset({("gl", "team-a")}))
    # Like the admin area: not even told it exists.
    assert api.get("/api/v1/profiles").status_code == 404
    api.who["v"] = CERT
    listed = api.get("/api/v1/profiles").json()
    assert [p["name"] for p in listed["profiles"]] == ["Prudent"] and {"instance": "gl", "path": "team-a/sub"} in listed["groups"]
    internal = {"name": "Interne critique", "exposure": "internal", "sso": True, "data": "sensitive", "criticality": "high", "reason": "derrière le VPN"}
    pid = api.post("/api/v1/profiles", json=internal).json()["id"]
    assert api.post("/api/v1/profiles", json=internal).status_code == 409
    # Before saving, what it would do: CVE-2099-1001 goes from critical to high on team-a's projects.
    assert api.post("/api/v1/profiles/preview", json={"assignment": {"instance": "gl", "path": "team-a", "kind": "group", "profile_id": pid}}).json() \
        == {"lower": 2, "higher": 0, "projects": 1}
    # Seen on 1.10.0: an unknown profile was a 500 and an empty body an estimate of zero; the interface then applied without asking.
    team_a = {"instance": "gl", "path": "team-a", "kind": "group"}
    assert api.post("/api/v1/profiles/preview", json={"assignment": {**team_a, "profile_id": 999999}}).status_code == 404
    assert api.post("/api/v1/profiles/preview", json={"id": 999999, "values": internal}).status_code == 404
    for body in ({}, {"id": pid}, {"values": internal}, {"assignment": {**team_a, "profile_id": -1}}, {"assignment": {**team_a, "profile_id": 2**63}},
                 {"id": pid, "values": internal, "assignment": {**team_a, "profile_id": pid}}):
        assert api.post("/api/v1/profiles/preview", json=body).status_code == 422, body
    assert api.post("/api/v1/profiles/preview", json={"id": pid, "values": internal}).status_code == 200
    assert api.post("/api/v1/profiles/preview", json={"assignment": {**team_a, "profile_id": None}}).status_code == 200
    assert api.put("/api/v1/profile-assignments", json={"instance": "gl", "path": "nowhere", "kind": "group", "profile_id": pid}).status_code == 404
    assert api.put("/api/v1/profile-assignments", json={"instance": "gl", "path": "team-a", "kind": "group", "profile_id": pid, "reason": "VPN"}).status_code == 200
    app = where(api, "CVE-2099-1001")["team-a/app"]
    # Internal network and SSO: 9.8 becomes 8.0, no longer « attackable from the network without privilege ».
    assert (app["base_score"], app["env_score"], app["env_severity"]) == (9.8, 8.0, "high")
    assert app["env_vector"].endswith("/CR:H/IR:H/AR:H/MAV:A/MPR:L")
    assert {x["path"]: x["profile"] for x in api.get("/api/v1/cves/CVE-2099-1001/context").json()["projects"]}["team-a/app"] == "Interne critique"
    assert listed["default"] == api.get("/api/v1/profiles").json()["default"]
    assert next(p for p in api.get("/api/v1/profiles").json()["profiles"] if p["id"] == pid)["groups"] == 1
    # A changed profile moves every project that uses it; the change is kept with its reason.
    assert api.put(f"/api/v1/profiles/{pid}", json={**internal, "exposure": "internet", "sso": False, "reason": "republié"}).status_code == 200
    assert where(api, "CVE-2099-1001")["team-a/app"]["env_score"] == 9.8
    history = api.get(f"/api/v1/profiles/{pid}/history").json()
    assert history[0]["action"] == "profile.update" and history[0]["after"]["reason"] == "republié"
    # Deleted: its groups fall back to the prudent default. The default itself cannot go.
    assert api.delete(f"/api/v1/profiles/{pid}").status_code == 204
    assert api.delete(f"/api/v1/profiles/{listed['default']}").status_code == 409
    assert asyncio.run(sql(database_url, "SELECT count(*) FROM env_assignments")) == 0


def decide(api, key, **body):
    return api.post(f"/api/v1/cves/{key}/decisions", json={"scope": "org", "direction": "lower", "response": "deferred",
                                                          "justifications": ["config"], "days": 90, **body})


def test_cert_decisions(ctx, database_url):
    api = ctx
    alice = Viewer("s-alice", "alice", namespaces=frozenset({("gl", "team-a")}), maintains=frozenset({("gl", "team-a")}))
    api.who["v"] = alice
    # A team proposes for what it maintains; the organisation is the CERT's.
    assert decide(api, "CVE-2099-1001").status_code == 403
    proposed = decide(api, "CVE-2099-1001", scope="project", instance="gl", path="team-a/app", justifications=["path"]).json()
    assert proposed["status"] == "proposed" and where(api, "CVE-2099-1001")["team-a/app"]["response"] == "out_of_cycle"
    api.who["v"] = CERT
    for bad in ({"response": None}, {"justifications": ["threat"]}, {"justifications": []}, {"justifications": ["protection"]},
                {"scope": "group", "instance": "gl", "path": "nowhere"}, {"scope": "org", "instance": "gl"}):
        assert decide(api, "CVE-2099-1001", **bad).status_code in (404, 422), bad
    assert api.post(f"/api/v1/decisions/{proposed['id']}/accept").json()["status"] == "active"
    app = where(api, "CVE-2099-1001")["team-a/app"]
    assert app["response"] == "deferred" and app["decision"] == proposed["id"]
    queue = api.get("/api/v1/cert/queue").json()
    assert queue["counts"]["proposals"] == 0 and [x["key"] for x in queue["contested"]] == []

    # Exploited (KEV) in production: lowering never goes below « out of cycle »; the not-concerned verdict does.
    asyncio.run(sql(database_url, "INSERT INTO vuln_kev (cve, date_added, ransomware) VALUES ('CVE-2099-1002', current_date, false)"))
    queue = api.get("/api/v1/cert/queue").json()
    assert [x["key"] for x in queue["threats"]] == ["CVE-2099-1002"]
    assert decide(api, "CVE-2099-1002").status_code == 422          # « lower » to deferred under the floor
    # The policy already says « out of cycle » there (exploited, a test dependency one step down): nothing left to lower.
    assert decide(api, "CVE-2099-1002", response="out_of_cycle").status_code == 422
    assert where(api, "CVE-2099-1002")["team-a/app"]["response"] == "out_of_cycle"
    decide(api, "CVE-2099-1002", direction="not_affected", response=None, justifications=["runtime"])
    assert where(api, "CVE-2099-1002")["team-a/app"]["response"] == "deferred"
    assert api.get("/api/v1/cert/queue").json()["threats"] == []

    # The threat changed since: the decision lifts itself and comes back to the CERT.
    asyncio.run(sql(database_url, "INSERT INTO vuln_kev (cve, date_added, ransomware) VALUES ('CVE-2099-1001', current_date, true)"))
    asyncio.run(lapse(database_url))
    lapsed = api.get("/api/v1/cves/CVE-2099-1001/context").json()["decisions"][0]
    assert (lapsed["status"], lapsed["closed_reason"]) == ("lapsed", "entrée dans KEV")
    # Nobody lifted it: the audit log still says when and why.
    entry = api.get("/api/v1/admin/audit?action=decision.lapse").json()["items"][0]
    assert (entry["actor"], entry["target"], entry["after"]["reason"]) == ("periskope", "cve:CVE-2099-1001", "entrée dans KEV")
    # Exploited by a ransomware campaign: immediate, whatever else.
    assert where(api, "CVE-2099-1001")["team-a/app"]["response"] == "immediate"
    assert [x["key"] for x in api.get("/api/v1/cert/queue").json()["lapsed"]] == ["CVE-2099-1001"]

    # Ending soon, extended; a refused proposal; a team withdraws its own proposal only.
    short = decide(api, "CVE-2099-1001", direction="confirm", response=None, justifications=[], days=5).json()
    assert [x["id"] for x in api.get("/api/v1/cert/queue").json()["expiring"]] == [short["id"]]
    api.post(f"/api/v1/decisions/{short['id']}/extend", json={"days": 90})
    assert api.get("/api/v1/cert/queue").json()["expiring"] == []
    api.who["v"] = alice
    mine = decide(api, "CVE-2099-1001", scope="group", instance="gl", path="team-a", direction="confirm", response=None, justifications=[]).json()
    assert api.delete(f"/api/v1/decisions/{short['id']}").status_code == 404   # not even told it exists
    assert api.delete(f"/api/v1/decisions/{mine['id']}").status_code == 204
    api.who["v"] = CERT
    other = decide(api, "CVE-2099-1001", scope="project", instance="gl", path="team-a/app", direction="confirm", response=None, justifications=[])
    assert other.json()["status"] == "active"
    assert api.get("/api/v1/cert/summary").json()["active"] == {"not_affected": 1, "confirm": 2}
    # Read by the team on its project's CVE: organisation-wide decisions and those on its groups and projects.
    api.who["v"] = alice
    assert {d["scope"] for d in api.get("/api/v1/cves/CVE-2099-1001/context").json()["decisions"]} == {"org", "project", "group"}
    api.who["v"] = Viewer("s-bob", "bob", namespaces=frozenset({("gl", "team-ab")}))
    assert {d["scope"] for d in api.get("/api/v1/cves/CVE-2099-1001/context").json()["decisions"]} == {"org"}


async def lapse(database_url):
    pool = await connect(database_url)
    await decisions.lapse(pool)
    await pool.close()


async def test_respond_and_ssvc(db):  # noqa: F811
    one = lambda q, *a: db.fetchval(q, *a)
    assert await one("SELECT respond('immediate', true, NULL, NULL, false, true)") == "out_of_cycle"
    assert await one("SELECT respond('immediate', false, 'lower', 'deferred', true, true)") == "out_of_cycle"
    assert await one("SELECT respond('immediate', false, 'lower', 'deferred', true, false)") == "deferred"
    assert await one("SELECT respond('immediate', false, 'not_affected', NULL, true, true)") == "deferred"
    assert await one("SELECT respond('scheduled', false, 'raise', 'immediate', false, false)") == "immediate"
    # Raising never lowers, lowering never raises.
    assert await one("SELECT respond('immediate', false, 'lower', 'scheduled', false, true)") == "scheduled"
    assert await one("SELECT respond('out_of_cycle', false, 'lower', 'immediate', false, true)") == "out_of_cycle"
    assert await one("SELECT ssvc(true, 0, 0.1, 'low', NULL, false, true)") == "immediate"
    # The effective vector: a service on the internal network (AV:A) is no longer « strong ».
    assert await one("SELECT ssvc(false, 0, 0.1, 'high', 'CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', true, false)") == "scheduled"
    assert await one("SELECT ssvc(false, 0, 0.1, 'high', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', true, false)") == "out_of_cycle"


async def test_epss_peak(db):  # noqa: F811
    from periskope_scheduler.feeds import epss_peak

    await db.execute("TRUNCATE vuln_epss, vuln_epss_peak")
    await db.executemany("INSERT INTO vuln_epss (cve, score, percentile) VALUES ($1, $2, 0.5)", [("CVE-A", 0.5), ("CVE-B", 0.01)])
    async with db.acquire() as conn:
        await epss_peak(conn, 0.1)
        # Above the threshold when first seen: it crossed at an unknown date, the deadline keeps its detection.
        assert dict(await conn.fetch("SELECT cve, above_since::text FROM vuln_epss_peak")) == {"CVE-A": "-infinity", "CVE-B": None}
        await conn.execute("UPDATE vuln_epss SET score = CASE cve WHEN 'CVE-A' THEN 0.02 ELSE 0.3 END")
        await epss_peak(conn, 0.1)
        rows = {r["cve"]: r for r in await conn.fetch("SELECT * FROM vuln_epss_peak")}
    # A drop keeps the peak (no flapping); a crossing starts the clock today.
    assert rows["CVE-A"]["score"] == pytest.approx(0.5) and rows["CVE-A"]["above_since"] is not None
    assert rows["CVE-B"]["score"] == pytest.approx(0.3) and str(rows["CVE-B"]["above_since"]) == str(await db.fetchval("SELECT current_date"))


def test_certfr_feed():
    from periskope_scheduler.feeds import parse_certfr

    doc = [{"reference": "CERTFR-2026-ALE-010", "title": "Vulnérabilité dans X", "cves": [{"name": "CVE-2026-1"}, {"name": "not-a-cve"}],
            "revisions": [{"revision_date": "2026-11-20T10:00:00.000000"}]},
           {"reference": "CERTFR-2026-ALE-002", "title": "Ancienne", "cves": ["cve-2026-1", "CVE-2026-2"], "date": "2026-03-01"}]
    rows, latest = parse_certfr(json.dumps(doc).encode())
    # One row per CVE, its earliest alert.
    assert sorted((r[0], r[1], str(r[3])) for r in rows) == [("CVE-2026-1", "CERTFR-2026-ALE-002", "2026-03-01"), ("CVE-2026-2", "CERTFR-2026-ALE-002", "2026-03-01")]
    assert latest == "2026-03-01"
    assert parse_certfr(json.dumps({"items": doc[:1]}).encode())[1] == "2026-11-20"


def test_environmental_score():
    internal = environment.Profile(1, "interne", "internal", True, "sensitive", "high")
    s = environment.score(CRITICAL, internal)
    assert (s.base, s.env, s.severity) == (9.8, 8.0, "high") and s.effective == "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    # CVSS 4.0 as well, a vector without prefix read as 3.1, CVSS 2 and garbage left out.
    v4 = environment.score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                           environment.Profile(2, "outils", "internal", True, "internal", "low"))
    assert (v4.base, v4.env, v4.severity) == (9.3, 7.2, "high")
    assert environment.score("(AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)", internal).env == 8.0
    assert environment.score("AV:N/AC:L/Au:N/C:P/I:P/A:P", internal) is None and environment.base_score("garbage") is None
    # The project's own profile, else its nearest group's, else the default.
    assert environment.resolve(("gl", "a/b/c", "a/b"), {("gl", "a"): 5}, 1) == 5
    assert environment.resolve(("gl", "a/b/c", "a/b"), {("gl", "a"): 5, ("gl", "a/b/c"): 7}, 1) == 7
    assert environment.resolve(("gl", "ab/c", "ab"), {("gl", "a"): 5}, 1) == 1


def test_queue_per_project_and_decision_rules(ctx, database_url):
    api = ctx
    api.who["v"] = CERT
    asyncio.run(sql(database_url, "INSERT INTO vuln_kev (cve, date_added, ransomware) VALUES ('CVE-2099-1001', current_date, false)"))
    threats = lambda: {x["key"]: x["projects"] for x in api.get("/api/v1/cert/queue").json()["threats"]}
    assert threats() == {"CVE-2099-1001": 2}
    # A decision on one project leaves the CVE in the queue for the other one, until a decision covers it too.
    one = decide(api, "CVE-2099-1001", scope="project", instance="gl", path="team-a/app", direction="not_affected", response=None, justifications=["path"]).json()
    assert threats() == {"CVE-2099-1001": 1}
    # Only a CVE open in the scope, moved the way the decision says, with each reason once.
    assert decide(api, "CVE-1999-0000").status_code == 404
    assert decide(api, "CVE-2099-1002", scope="group", instance="gl", path="team-ab").status_code == 404
    assert decide(api, "CVE-2099-1001", response="immediate").status_code == 422          # « lower » to the most urgent
    assert decide(api, "CVE-2099-1001", direction="raise", response="deferred", justifications=["threat"]).status_code == 422
    org = decide(api, "CVE-2099-1001", direction="confirm", response=None, justifications=[]).json()
    assert threats() == {}
    # A new decision on the same scope replaces the one in force; refusing or accepting twice is refused.
    again = decide(api, "CVE-2099-1001", direction="confirm", response=None, justifications=[]).json()
    replaced = {d["id"]: d for d in api.get("/api/v1/cves/CVE-2099-1001/context").json()["decisions"]}[org["id"]]
    assert (replaced["status"], replaced["closed_reason"]) == ("revoked", f"remplacée par la décision n° {again['id']}")
    assert api.post(f"/api/v1/decisions/{one['id']}/accept").status_code == 409
    # Run out: back in the queue, and the policy applies again.
    asyncio.run(sql(database_url, "UPDATE cert_decisions SET expires_at = now() - interval '1 minute' WHERE id = $1", one["id"]))
    asyncio.run(lapse(database_url))
    lapsed = {d["id"]: d["status"] for d in api.get("/api/v1/cert/queue").json()["lapsed"]}
    assert lapsed == {one["id"]: "expired"}
    # The menu counts CVEs, not lines.
    assert api.get("/api/v1/cert/queue").json()["total"] == 1


def test_deadline_runs_from_kev_when_it_comes_after_the_detection(ctx, database_url):
    api = ctx
    api.who["v"] = CERT
    key = "CVE-2099-1001"                 # detected 30 days ago

    async def follow():
        pool = await connect(database_url)
        await vulns.ledger(pool)
        await pool.close()

    def started():
        """When the deadline of team-a/app runs from, and whether it is past, once the scheduler has passed."""
        asyncio.run(follow())
        app = where(api, key)["team-a/app"]
        listed = next(x for x in api.get("/api/v1/vulnerabilities").json()["items"] if x["key"] == key)
        assert listed["deadline_at"] == min(p["deadline_at"] for p in where(api, key).values())      # the list and the projects give one date
        delay = api.get(f"/api/v1/cves/{key}/context").json()["sla_hours"][app["response"]]
        return datetime.fromisoformat(app["deadline_at"]) - timedelta(hours=delay), datetime.fromisoformat(app["detected_at"]), app["overdue"]

    asyncio.run(sql(database_url, "INSERT INTO vuln_kev (cve, date_added, ransomware) VALUES ($1, current_date - 400, true)", key))
    start, detected, late = started()
    assert start == detected and late      # already in KEV when detected: from the detection
    added = asyncio.run(sql(database_url, "UPDATE vuln_kev SET date_added = current_date - 2 WHERE cve = $1 RETURNING date_added::timestamptz", key))
    start, _, late = started()
    assert start == added and not late     # detected first, in KEV 2 days ago: from its entry into KEV


def test_retain_a_source(ctx, database_url):
    api = ctx
    api.who["v"] = CERT
    body = {"scope": "project", "instance": "gl", "path": "team-a/app", "direction": "source", "source": "GITHUB", "justifications": [], "days": 90}
    post = lambda **b: api.post("/api/v1/cves/CVE-2099-1001/decisions", json={**body, **b})
    assert post(comment=None).status_code == 422 and post(source="OSV", comment="x").status_code == 422
    kept = post(comment="GitHub lit le bon chemin de code").json()
    # GitHub's 3.7 is now the base in that project, the other team's project keeps NVD's 9.8; the queue no longer lists it as contested.
    assert where(api, "CVE-2099-1001")["team-a/app"]["base_score"] == 3.7 and where(api, "CVE-2099-1001")["team-ab/other"]["base_score"] == 9.8
    assert api.get("/api/v1/cert/queue").json()["contested"] == []
    # A response decision on the same project still holds: retaining a source never hides it.
    decide(api, "CVE-2099-1001", scope="project", instance="gl", path="team-a/app", direction="not_affected", response=None, justifications=["path"])
    assert where(api, "CVE-2099-1001")["team-a/app"]["response"] == "deferred"
    # A source changes its vector: the retained source is lifted.
    asyncio.run(sql(database_url, "UPDATE dt_findings SET vector = $1 WHERE key = 'CVE-2099-1001' AND source = 'GITHUB'", CRITICAL))
    asyncio.run(lapse(database_url))
    status = {d["id"]: (d["status"], d["closed_reason"]) for d in api.get("/api/v1/cves/CVE-2099-1001/context").json()["decisions"]}
    assert status[kept["id"]] == ("lapsed", "une source a revu son score")


def test_auditor_reads_and_scope_of_counts(ctx):
    api = ctx
    api.who["v"] = CERT
    decide(api, "CVE-2099-1001", scope="project", instance="gl", path="team-a/app", direction="not_affected", response=None, justifications=["path"])
    api.who["v"] = Viewer("s-aud", "aud", reads_all=True)
    for path in ("/api/v1/cert/queue", "/api/v1/profiles", "/api/v1/admin/audit"):
        assert api.get(path).status_code == 200, path
    assert decide(api, "CVE-2099-1001").status_code == 403
    assert api.post("/api/v1/profiles", json={"name": "x", "exposure": "internet", "sso": False, "data": "public", "criticality": "low", "reason": "r"}).status_code == 404
    # Counted where it applies: the other team does not count a decision on team-a's project; a CVE it does not have is not even shown.
    bob = Viewer("s-bob", "bob", namespaces=frozenset({("gl", "team-ab")}))
    api.who["v"] = bob
    assert api.get("/api/v1/cert/summary").json()["active"] == {}
    assert api.get("/api/v1/cves/CVE-2099-1002/context").status_code == 404


def test_refusal_needs_a_reason_and_ids_are_bounded(ctx):
    api = ctx
    api.who["v"] = Viewer("s-alice", "alice", namespaces=frozenset({("gl", "team-a")}), maintains=frozenset({("gl", "team-a")}))
    proposed = decide(api, "CVE-2099-1001", scope="project", instance="gl", path="team-a/app", justifications=["path"]).json()
    api.who["v"] = CERT
    assert api.post(f"/api/v1/decisions/{proposed['id']}/refuse", json={}).status_code == 422
    assert api.post(f"/api/v1/decisions/{proposed['id']}/refuse", json={"reason": "   "}).status_code == 422
    assert api.post(f"/api/v1/decisions/{proposed['id']}/refuse", json={"reason": "pas de preuve"}).json()["closed_reason"] == "pas de preuve"
    # Past bigint: refused as invalid, not a database error.
    assert api.delete("/api/v1/decisions/99999999999999999999").status_code == 422
    # A wrong method on a reserved route reads like a missing route.
    assert api.patch("/api/v1/admin/audit").status_code == api.get("/api/v1/nothing-here").status_code == 404


def test_decisions_judged_again_and_refreshed_one_at_a_time(ctx, database_url):
    api = ctx
    alice = Viewer("s-alice", "alice", namespaces=frozenset({("gl", "team-a")}), maintains=frozenset({("gl", "team-a")}))
    api.who["v"] = alice
    proposed = decide(api, "CVE-2099-1002", scope="project", instance="gl", path="team-a/app", response="deferred", justifications=["runtime"]).json()
    # Exploited since the proposal: accepting it now would go under the floor.
    asyncio.run(sql(database_url, "INSERT INTO vuln_kev (cve, date_added, ransomware) VALUES ('CVE-2099-1002', current_date, false)"))
    api.who["v"] = CERT
    refused = api.post(f"/api/v1/decisions/{proposed['id']}/accept")
    assert refused.status_code == 409 and "plancher" in refused.json()["detail"]
    # Nothing to arbitrate between sources on a CVE only one source scores; a decision past its end is not revived.
    assert decide(api, "CVE-2099-1002", direction="source", source="NVD", response=None, justifications=[], comment="x").status_code == 422
    short = decide(api, "CVE-2099-1001", direction="confirm", response=None, justifications=[], days=1).json()
    asyncio.run(sql(database_url, "UPDATE cert_decisions SET expires_at = now() - interval '1 minute' WHERE id = $1", short["id"]))
    assert api.post(f"/api/v1/decisions/{short['id']}/extend", json={"days": 30}).status_code == 409

    async def twice():
        pool = await connect(database_url)
        await asyncio.gather(environment.refresh(pool), environment.refresh(pool))
        await pool.close()
    asyncio.run(twice())
