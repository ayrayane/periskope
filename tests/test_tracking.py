"""Following CVEs through: a deadline that no release restarts, who is on the urgent ones, the figures team by team, the register, where a
component is used, whether a version may be shipped, and the alerts."""
import asyncio
import csv
import io
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from itertools import pairwise

import httpx
import pytest
import respx
from periskope_db import Viewer, connect, vulns

sys.path.insert(0, os.path.dirname(__file__))
import test_dtrack as dt
from test_dtrack import FINDINGS, PORTAIL, PROD, RCE, TEST, brick, dt_env, finding  # noqa: F401 (fixture)
from test_integration import client, db  # noqa: F401 (fixtures)

NOW = datetime.now(UTC)
ROOT = Viewer("s-root", "root", admin=True)
ALICE = Viewer("s-alice", "alice", namespaces=frozenset({("gl", "team-a")}))
BOB = Viewer("s-bob", "bob", namespaces=frozenset({("gl", "team-ab")}))


def run(database_url, *statements):
    """Each statement in turn (a string, or one with its arguments); the last one's rows."""
    async def go():
        pool = await connect(database_url)
        for s in statements:
            rows = await pool.fetch(*([s] if isinstance(s, str) else s))
        await pool.close()
        return [dict(r) for r in rows]
    return asyncio.run(go())


def ledger(database_url):
    async def go():
        pool = await connect(database_url)
        done = await vulns.ledger(pool)
        await pool.close()
        return done
    return asyncio.run(go())


@pytest.fixture
def tracked(dt_env, database_url):  # noqa: F811
    run(database_url, "DELETE FROM cve_issues", "DELETE FROM audit_log")
    asyncio.run(dt.setup(database_url))
    dt_env.who["v"] = ROOT
    return dt_env


def line_of(api, key):
    return next(v for v in api.get("/api/v1/vulnerabilities").json()["items"] if v["key"] == key)


def test_shipping_again_with_the_flaw_does_not_restart_its_deadline(tracked, database_url, monkeypatch):
    """Dependency-Track dates a finding from the version it is in, and each release is a new version there."""
    before = line_of(tracked, "CVE-2021-44228")
    assert before["overdue"] == 1
    # 1.4 replaces 1.1 and 1.2 everywhere, still with log4j: found « today » in 1.4.
    monkeypatch.setattr(dt, "PROJECTS", [*dt.PROJECTS, brick("b-app-14", "team-a/app", "1.4")])
    monkeypatch.setattr(dt, "CONTENTS", {PROD: ["b-app-14", "b-lib", "b-x"], TEST: ["b-app-13"], PORTAIL: ["b-app-14"]})
    asyncio.run(dt.setup(database_url, {**FINDINGS, "b-app-14": [finding("log4j-core", "CVE-2021-44228", "CRITICAL", vector=RCE, kev=True, days=0)]}))
    after = line_of(tracked, "CVE-2021-44228")
    assert (after["detected_at"], after["deadline_at"], after["overdue"]) == (before["detected_at"], before["deadline_at"], 1)
    row, = run(database_url, "SELECT opened_at, deadline_at, closed_at FROM vuln_ledger WHERE key = 'CVE-2021-44228'")
    assert (NOW - row["opened_at"]).days == 400 and row["closed_at"] is None
    # The version is known an hour before its CVEs: they leave, then come back. The same line goes on; nothing was corrected.
    state = run(database_url, "SELECT project_id, findings FROM dt_state WHERE findings @> '[{\"key\": \"CVE-2021-44228\"}]'")[0]
    run(database_url, ("UPDATE dt_state SET findings = '[]' WHERE project_id = $1", state["project_id"]))
    assert ledger(database_url)["closed"] >= 1
    run(database_url, ("UPDATE dt_state SET findings = $2 WHERE project_id = $1", state["project_id"],
                       [{**f, "detected_at": NOW.isoformat()} for f in state["findings"]]))
    assert ledger(database_url)["back"] >= 1
    rows = run(database_url, "SELECT opened_at, closed_at FROM vuln_ledger WHERE key = 'CVE-2021-44228'")
    assert [((NOW - r["opened_at"]).days, r["closed_at"]) for r in rows] == [(400, None)]


def test_who_is_on_what_cannot_wait(tracked, database_url):
    """The scope's figures, its teams', the lines to chase with who is on each, and the register: all of the reader's projects, only theirs."""
    api = tracked
    whole = api.get("/api/v1/tracking").json()
    assert whole["level"] == "instance" and [r["key"] for r in whole["rows"]] == ["gl"]
    t = whole["total"]
    listed = api.get("/api/v1/vulnerabilities").json()["items"]
    assert t["open"] == sum(v["projects"] for v in listed) and t["overdue"] == sum(v["overdue"] for v in listed) == 1 and t["immediate"] == 1
    assert t["stages"] == {"none": 1, "open": 0, "taken": 0, "mr": 0, "closed": 0, "unread": 0} and (t["due"], t["on_time"]) == (1, 0)
    # Followed since today: no move « over a month » is claimed.
    assert whole["followed_a_month"] is False
    groups = api.get("/api/v1/tracking?instance=gl").json()
    assert groups["level"] == "group" and [(r["key"], r["overdue"]) for r in groups["rows"]] == [("team-a", 1), ("team-ab", 0)]
    assert sum(r["open"] for r in groups["rows"]) == t["open"]
    # A group whose projects are all its own: team by team stops there, project by project starts.
    assert [(r["key"]) for r in api.get("/api/v1/tracking?instance=gl&namespace=team-ab").json()["rows"]] == ["team-ab/other"]

    late, = api.get("/api/v1/tracking/urgent").json()["items"]
    assert (late["path"], late["key"], late["title"], late["response"], late["stage"], late["issue"]) == (
        "team-a/app", "CVE-2021-44228", "faille CVE-2021-44228", "immediate", "none", None)
    pid = run(database_url, "SELECT id FROM projects WHERE path = 'team-a/app'")[0]["id"]

    def issue(**changes):
        run(database_url, "DELETE FROM cve_issues", ("INSERT INTO cve_issues (project_id, key, iid, url, created_by, state, assignees, mrs) VALUES ($1, 'CVE-2021-44228', 12, 'u', 'x', $2, $3, $4)",
                                                     pid, changes.get("state", "opened"), changes.get("assignees", []), changes.get("mrs", 0)))
        row, = api.get("/api/v1/tracking/urgent").json()["items"]
        mine = len(api.get(f"/api/v1/tracking/urgent?who={row['stage']}").json()["items"])
        return row["stage"], mine, len(api.get("/api/v1/tracking/urgent?who=nobody").json()["items"])
    # stage, found by its own filter, counted as nobody's.
    assert issue() == ("open", 1, 1) and issue(assignees=["carol"]) == ("taken", 1, 0) and issue(assignees=["carol"], mrs=1) == ("mr", 1, 0)
    # Closed in GitLab while the CVE still runs: nobody's any more. Not shown by GitLab: unknown, never « nobody ».
    assert issue(state="closed", assignees=["carol"], mrs=1) == ("closed", 1, 1) and issue(state=None) == ("unread", 1, 0)

    issue(assignees=["carol", "dan"])
    register = api.get("/api/v1/tracking/register.csv?instance=gl")
    assert register.headers["content-type"].startswith("text/csv") and "periskope-registre-cve-gl-" in register.headers["content-disposition"]
    rows = list(csv.DictReader(io.StringIO(register.text.lstrip("\ufeff")), delimiter=";"))
    log4j, = [r for r in rows if r["CVE"] == "CVE-2021-44228"]
    assert (log4j["projet"], log4j["état"], log4j["dans les délais"], log4j["responsables"], log4j["état de l'issue"], log4j["réponse"]) == ("app", "ouverte", "non", "carol dan", "ouverte", "Immédiat")
    assert log4j["composants"] == "org.example:log4j-core 1.0" and int(log4j["jours de retard"]) == 393 and len(rows) == t["open"]

    for viewer, seen in ((ALICE, {"team-a/app"}), (BOB, {"team-ab/other"})):
        api.who["v"] = viewer
        rows = list(csv.DictReader(io.StringIO(api.get("/api/v1/tracking/register.csv").text.lstrip("\ufeff")), delimiter=";"))
        assert {f"{r['groupe']}/{r['projet']}" for r in rows} == seen
        assert api.get("/api/v1/tracking").json()["total"]["open"] == len(rows)
    assert api.get("/api/v1/tracking/urgent").json()["items"] == [] and api.get("/api/v1/tracking/urgent?owner=x").status_code == 422


def test_the_month_behind_the_figures(tracked, database_url):
    """What came, was corrected and is late, against a month ago; corrected on time counts what is still late; months before the first one
    followed are not drawn."""
    api = tracked
    pid = run(database_url, "SELECT id FROM projects WHERE path = 'team-ab/other'")[0]["id"]
    ago = lambda d: NOW - timedelta(days=d)
    rows = [("CVE-1", ago(80), ago(60), "immediate", ago(73)),    # corrected late, more than a month ago
            ("CVE-2", ago(40), ago(10), "scheduled", ago(-50)),   # corrected on time this month
            ("CVE-3", ago(12), ago(8), "immediate", ago(5)),      # corrected on time, in four days
            ("CVE-4", ago(200), None, "scheduled", ago(110)),     # late for more than a month
            ("CVE-5", ago(50), None, "out_of_cycle", ago(20)),    # late since this month
            ("CVE-6", ago(3), None, "deferred", None)]            # new, without a deadline
    run(database_url, "DELETE FROM vuln_ledger", *[(
        "INSERT INTO vuln_ledger (project_id, key, opened_at, closed_at, response, deadline_at, seen_at) VALUES ($1, $2, $3, $4, $5, $6, $7)", pid, k, o, c, r, d, ago(75)) for k, o, c, r, d in rows])
    found = api.get("/api/v1/tracking").json()
    t = found["total"]
    assert found["followed_a_month"] and (t["open"], t["open_before"], t["opened"], t["fixed"]) == (3, 3, 2, 2)
    assert (t["overdue"], t["overdue_before"], t["on_time"], t["due"]) == (2, 1, 2, 5)
    assert (t["immediate_fixed"], round(t["immediate_days"])) == (2, 24) and datetime.fromisoformat(t["oldest"]) == ago(110)
    months = api.get("/api/v1/indicators?months=12").json()["months"]
    assert months[0]["month"] == ago(75).strftime("%Y-%m-01") and sum(m["fixed"] for m in months) == 3 and months[-1]["open_stock"] == 3
    assert all(a["open_stock"] + b["opened"] - b["open_stock"] == b["fixed"] for a, b in pairwise(months))


def test_where_a_component_is_used(tracked, database_url, monkeypatch):
    """Asked before any CVE names it: the running versions that hold it, and what an absence does not prove."""
    parts = {"b-app-12": [("org.apache.logging.log4j", "log4j-core", "2.14.1"), ("org.example", "log4j-helper", "1.0")],
             "b-app-13": [("org.apache.logging.log4j", "log4j-core", "2.17.1")], "b-app-11": [("org.apache.logging.log4j", "log4j-core", "2.14.1")],
             "b-other": [("org.apache.logging.log4j", "log4j-core", "2.14.1"), (None, "libssl3", "3.0.11")], "b-x": [(None, "secret-lib", "9")]}
    fake, asked = dt.fake_dt, []

    def with_parts(findings=FINDINGS):
        dt_client = fake(findings)
        answer = dt_client._transport.handler

        def handle(req):
            asked.append(req.url.path)
            u = req.url.path.rsplit("/", 1)[1]
            if req.url.path.startswith("/api/v1/component/project/") and u in parts:
                return httpx.Response(200, json=[{"group": g, "name": n, "version": v, "purl": f"pkg:maven/{g}/{n}@{v}?type=jar" if g else None} for g, n, v in parts[u]]
                                      if req.url.params["pageNumber"] == "1" else [])
            return answer(req)
        return httpx.AsyncClient(base_url="https://dt.test/api", headers={"X-Api-Key": "k"}, transport=httpx.MockTransport(handle))
    monkeypatch.setattr(dt, "fake_dt", with_parts)
    run(database_url, "DELETE FROM dt_projects")
    asyncio.run(dt.setup(database_url))
    find = lambda q: tracked.get(f"/api/v1/dt/components?{q}").json()
    found = find("q=log4j-core")
    assert [(i["name"], i["version"], i["places"]) for i in found["items"]] == [("org.apache.logging.log4j:log4j-core", "2.17.1", 1), ("org.apache.logging.log4j:log4j-core", "2.14.1", 3)]
    assert found["projects"] == 2 and found["read"] == 5
    assert [(p["path"], p["version"], p["trees"]) for p in found["items"][1]["projects"]] == [
        ("team-a/app", "1.1", "Portail 1.0"), ("team-a/app", "1.2", "CMS 5.2.0"), ("team-ab/other", "2.0", "Dependency-Track (hors version livrée)")]
    # A version that carries a known flaw comes before the latest one.
    run(database_url, "INSERT INTO dt_findings (project, component, vuln, key, cve, severity, component_name, component_version) SELECT uuid, 'c', 'v', 'CVE-T-9', true, 'high',"
                      " 'org.apache.logging.log4j:log4j-core', '2.14.1' FROM dt_projects WHERE name = 'team-ab/other'")
    assert [(i["version"], i["cves"]) for i in find("q=log4j-core")["items"]] == [("2.14.1", 1), ("2.17.1", 0)]
    # Its version narrows it, in any order and however it is written; the component asked for comes before those that only hold its name.
    assert [i["places"] for i in find("q=2.14.1+log4j-core")["items"]] == [3] == [i["places"] for i in find("q=org.apache.logging.log4j:log4j-core@2.14.1")["items"]]
    assert [i["name"].split(":")[-1] for i in find("q=log4j")["items"]] == ["log4j-core", "log4j-core", "log4j-helper"]
    # Not there: how many versions say so, and how many projects say nothing (lib has no SBOM).
    absent = find("q=xz-utils")
    assert absent["items"] == [] and (absent["read"], absent["count"]) == (5, 0) and absent["blind"] >= 1
    # Another team's use is not shown, nor counted.
    tracked.who["v"] = BOB
    assert [(i["places"], i["projects"][0]["path"], i["cves"]) for i in find("q=log4j")["items"]] == [(1, "team-ab/other", 1)] and find("q=secret-lib")["count"] == 0
    tracked.who["v"] = ALICE
    assert [i["cves"] for i in find("q=log4j-core")["items"]] == [0, 0]       # open in Bob's project alone: not told to her
    # The next sync reads no component list again: nothing changed.
    tracked.who["v"] = ROOT
    asked.clear()
    asyncio.run(dt.setup(database_url))
    assert not [p for p in asked if "/component/project/b-" in p] and find("q=log4j-core")["projects"] == 2


def test_what_stands_in_the_way_of_shipping(tracked, database_url):
    api = tracked
    at = lambda: {t["name"]: {k: t[k] for k in ("immediate", "overdue", "expired", "no_sbom")} for t in api.get("/api/v1/dt/versions?instance=gl").json()}
    assert at() == {"CMS 5.2.0": {"immediate": 1, "overdue": 1, "expired": 1, "no_sbom": 1}, "CMS 5.3.0-rc": {"immediate": 0, "overdue": 0, "expired": 0, "no_sbom": 0},
                    "Portail 1.0": {"immediate": 1, "overdue": 1, "expired": 0, "no_sbom": 0}}
    # Alice does not see « mystery », a brick of 5.2.0: whatever hers say, that version is never ready to her; nor in a scope that leaves some out.
    partial = lambda q="": {t["name"]: t["partial"] for t in api.get(f"/api/v1/dt/versions{q}").json()}
    assert partial() == {"CMS 5.2.0": False, "CMS 5.3.0-rc": False, "Portail 1.0": False}
    api.who["v"] = ALICE
    assert partial() == {"CMS 5.2.0": True, "CMS 5.3.0-rc": False, "Portail 1.0": False}
    api.who["v"] = ROOT
    assert partial("?instance=gl&namespace=team-a/sub") == {"CMS 5.2.0": True}
    # The cyber cell's decision counts here as everywhere else, and so does the scope.
    assert api.post("/api/v1/cves/CVE-2021-44228/decisions", json={"scope": "org", "direction": "lower", "response": "out_of_cycle", "justifications": ["config"]}).status_code == 201
    ledger(database_url)
    assert (at()["Portail 1.0"]["immediate"], at()["Portail 1.0"]["overdue"]) == (0, 0)
    assert [f["response"] for f in api.get(f"/api/v1/dt/versions/{PORTAIL}").json()["findings"] if f["key"] == "CVE-2021-44228"] == ["out_of_cycle"]
    assert api.get("/api/v1/dt/versions?instance=gl&namespace=team-ab").json() == []
    run(database_url, "DELETE FROM cert_decisions")


def test_a_silent_workspace_is_named(tracked, database_url):
    silent = lambda: [x["instance"] for x in tracked.get("/api/v1/dt/work").json()["silent"]]
    assert silent() == []
    run(database_url, "UPDATE dt_projects SET synced_at = now() - interval '3 days'")
    assert silent() == ["gl"]


@pytest.fixture
def chat(database_url, monkeypatch, tmp_path):
    """The alerts sent by one pass of the scheduler."""
    from periskope_scheduler import app as scheduler
    (tmp_path / "s" / "periskope-alerts").mkdir(parents=True)
    (tmp_path / "s" / "periskope-alerts" / "url").write_text("https://chat.test/hooks/x")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("PERISKOPE_PUBLIC_URL", "https://periskope.test")

    def once(status=200):
        async def go():
            scheduler.state["db"] = await connect(database_url)
            with respx.mock:
                hook = respx.post("https://chat.test/hooks/x").mock(return_value=httpx.Response(status))
                await scheduler.alerts()
            await scheduler.state["db"].close()
            return [json.loads(c.request.content) for c in hook.calls]
        return [m for m in asyncio.run(go()) if m["props"]["kind"] in ("critical", "late", "digest")]
    return once


def test_an_old_cve_that_turns_urgent_is_told(tracked, database_url, chat):
    """Known for months, exploited since yesterday: one message for the CVE, whatever the projects; told again when its deadline passes."""
    ids = [r["id"] for r in run(database_url, "SELECT id FROM projects WHERE path IN ('team-a/app', 'team-a/sub/lib', 'team-ab/other') ORDER BY path")]
    run(database_url, "DELETE FROM vuln_ledger", *[(
        "INSERT INTO vuln_ledger (project_id, key, opened_at, response, response_at, deadline_at) VALUES ($1, 'CVE-2099-0400', now() - interval '90 days', 'immediate', $2, $3)",
        p, NOW - timedelta(days=since), NOW + timedelta(days=due)) for p, since, due in ((ids[0], 0, 7), (ids[1], 0, 7), (ids[2], 60, -50))])
    # The third has been urgent, and late, for two months: the old stock is not told.
    first, = chat()
    assert first["props"] == {"kind": "critical", "cve": "CVE-2099-0400", "response": "immediate", "projects": ["gl:team-a/app", "gl:team-a/sub/lib"]}
    assert "dans 2 projets" in first["text"] and "https://periskope.test/vulnerabilites/cve/CVE-2099-0400" in first["text"]
    assert chat() == []
    # Refused by the chat: told at the next pass.
    run(database_url, ("INSERT INTO cve_issues (project_id, key, iid, url, created_by, state, assignees) VALUES ($1, 'CVE-2099-0400', 3, 'u', 'x', 'opened', '{carol}')", ids[0]),
        ("UPDATE vuln_ledger SET deadline_at = now() - interval '1 hour' WHERE project_id = ANY($1)", ids[:2]))
    assert len(chat(500)) == 1
    late, = chat()
    assert late["props"]["kind"] == "late" and "team-a/app (pris par @carol), team-a/sub/lib (personne dessus)" in late["text"]
    # Fifteen at once (a threshold lowered): one message.
    fifteen = ("INSERT INTO vuln_ledger (project_id, key, opened_at, response, response_at, deadline_at) SELECT $1, 'CVE-2099-05' || n, now() - interval '90 days',"
               " 'immediate', now(), now() + interval '7 days' FROM generate_series(10, 24) n")
    run(database_url, (fifteen, ids[2]))
    many, = chat()
    assert many["text"].startswith("Periskope : 15 CVE passent en réponse Immédiat") and len(many["props"]["cves"]) == 15 and chat() == []


def test_the_ledger_dates_an_urgency_that_changes(tracked, database_url):
    run(database_url, "UPDATE vuln_ledger SET response = 'scheduled', response_at = opened_at WHERE key = 'CVE-2021-44228'")
    ledger(database_url)
    since = lambda: run(database_url, "SELECT response, response_at FROM vuln_ledger WHERE key = 'CVE-2021-44228'")[0]
    changed = since()
    assert changed["response"] == "immediate" and changed["response_at"] > NOW - timedelta(minutes=5)
    ledger(database_url)
    assert since() == changed


def test_a_new_deadline_shows_at_once(tracked):
    due = lambda: datetime.fromisoformat(line_of(tracked, "CVE-2021-44228")["deadline_at"])
    before = due()
    try:
        assert tracked.put("/api/v1/admin/settings", json={"sla_immediate_days": 5}).status_code == 200
        assert before - due() == timedelta(days=2)
    finally:
        tracked.put("/api/v1/admin/settings", json={"sla_immediate_days": 7})
    assert due() == before


def test_the_weekly_message(tracked, database_url):
    from periskope_scheduler import app as scheduler

    async def text():
        pool = await connect(database_url)
        out = await scheduler.digest(pool)
        await pool.execute("DELETE FROM vuln_ledger")
        empty = await scheduler.digest(pool)
        await pool.close()
        return out, empty
    said, empty = asyncio.run(text())
    assert "Hors délai : 1, la plus ancienne depuis 393 j." in said and "Urgentes ou en retard, sans personne dessus : 1." in said and "gl · team-a (1)" in said
    assert "en 30 jours)" not in said and empty is None


async def test_issues_are_read_where_they_stand(db, tmp_path):  # noqa: F811
    from periskope_clients.gitlab import GitLab
    from periskope_collector.worker import track_issues
    from periskope_core.settings import Instance
    pid = await db.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
    # Read first (its id is the smallest), and GitLab cannot serve it: those after it are read all the same, and it keeps what it had.
    broken = await db.fetchval("INSERT INTO projects (id, instance, gitlab_id, path, namespace_path, namespace_kind, default_branch) OVERRIDING SYSTEM VALUE"
                               " VALUES (-1, 'gl', 9977, 'broken/app', 'broken', 'group', 'main') RETURNING id")
    await db.execute("DELETE FROM cve_issues")
    await db.executemany("INSERT INTO vuln_ledger (project_id, key, opened_at, closed_at, response) VALUES ($1, $2, now(), $3, 'immediate') ON CONFLICT DO NOTHING",
                         [(pid, "CVE-T-1", None), (pid, "CVE-T-2", None), (pid, "CVE-T-3", None), (pid, "CVE-T-4", datetime.now(UTC)), (broken, "CVE-T-1", None)])
    await db.executemany("INSERT INTO cve_issues (project_id, key, iid, url, created_by, state) VALUES ($1, $2, $3, 'u', 'x', 'opened')",
                         [(pid, "CVE-T-1", 5), (pid, "CVE-T-2", 5), (pid, "CVE-T-3", 6), (pid, "CVE-T-4", 8), (broken, "CVE-T-1", 3)])
    (tmp_path / "token").write_text("t")
    asked = []

    def handle(req):
        if "/9977/" in req.url.path:
            return httpx.Response(400)
        asked.append((req.url.path, sorted(req.url.params.get_list("iids[]"))))
        # 6 is confidential to this token: GitLab leaves it out.
        return httpx.Response(200, json=[{"iid": 5, "state": "opened", "assignees": [{"username": "carol"}], "merge_requests_count": 1}])
    gl = GitLab("https://gitlab.test", tmp_path / "token", transport=httpx.MockTransport(handle))
    assert await track_issues({"db": db, "gl": gl, "instance": Instance(slug="gl", name="G", url="https://gitlab.test")}) == 2
    assert await db.fetchval("SELECT state FROM cve_issues WHERE project_id = $1", broken) == "opened"
    rows = {r["key"]: (r["state"], r["assignees"], r["mrs"], r["read_at"] is not None) for r in await db.fetch("SELECT * FROM cve_issues WHERE project_id = $1", pid)}
    # One call for the project; the CVE already closed is not asked about.
    assert asked == [("/api/v4/projects/7/issues", ["5", "6"])]
    assert rows == {"CVE-T-1": ("opened", ["carol"], 1, True), "CVE-T-2": ("opened", ["carol"], 1, True), "CVE-T-3": (None, [], 0, True), "CVE-T-4": ("opened", [], 0, False)}
    await db.execute("DELETE FROM cve_issues; DELETE FROM vuln_ledger WHERE key LIKE 'CVE-T-%'; DELETE FROM projects WHERE id = -1")
    await gl.aclose()


async def test_the_ledger_is_written_by_one_pass_at_a_time(db):  # noqa: F811
    async with db.acquire() as other, other.transaction():
        await other.execute("SELECT pg_advisory_xact_lock(4714)")
        waiting = asyncio.create_task(vulns.ledger(db))
        await asyncio.sleep(0.3)
        assert not waiting.done()
    assert "closed" in await waiting
