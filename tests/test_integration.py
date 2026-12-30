"""Scope filter, run lifecycle and API rules against a real PostgreSQL (and Valkey for the API)."""
import csv
import io
import json
import os
import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "packages/checks/tests"))

from fake_gitlab import context, good
from periskope_core.settings import Instance
from periskope_db import Viewer, connect, runs
from periskope_db.bootstrap import bootstrap

INSTANCE = Instance(slug="gl", name="GitLab", url="https://gitlab.test", tracked_namespaces=["team-a"])
PROJECTS = [(7, "team-a/app", "team-a"), (8, "team-a/sub/lib", "team-a/sub"), (9, "team-ab/other", "team-ab"), (10, "teamxa/x", "teamxa")]


@pytest.fixture
async def db(database_url):
    pool = await connect(database_url)
    await bootstrap(pool, {"gl": INSTANCE})
    # CASCADE also empties scope_decisions (it references projects): bootstrap again for the default decisions.
    await pool.execute("TRUNCATE projects, runs, project_state, fingerprints, run_evidence CASCADE")
    await bootstrap(pool, {"gl": INSTANCE})
    await pool.executemany(
        "INSERT INTO projects (instance, gitlab_id, path, namespace_path, namespace_kind, default_branch, sonar_key)"
        " VALUES ('gl', $1, $2, $3, 'group', 'main', replace($2, '/', '_'))",
        PROJECTS)
    await pool.execute("UPDATE projects SET topics = CASE gitlab_id WHEN 7 THEN '{prod}'::text[] WHEN 8 THEN '{dev,python}' ELSE '{}' END")
    yield pool
    await pool.close()


async def visible(db, viewer):
    where, params = viewer.where("p", 1)
    return sorted(r["path"] for r in await db.fetch(f"SELECT path FROM projects p WHERE {where}", *params))


async def test_scope_filter(db):
    member = Viewer("s1", "alice", namespaces=frozenset({("gl", "team-a")}))
    assert await visible(db, member) == ["team-a/app", "team-a/sub/lib"]
    # A namespace is a path prefix up to a slash, never a string prefix or a LIKE pattern.
    assert await visible(db, Viewer("s2", "bob", namespaces=frozenset({("gl", "team_a")}))) == []
    assert await visible(db, Viewer("s3", "carol", projects=frozenset({("gl", 9)}))) == ["team-ab/other"]
    assert await visible(db, Viewer("s4", "dan", namespaces=frozenset({("other", "team-a")}))) == []
    assert await visible(db, Viewer("s5", "eve")) == []
    assert len(await visible(db, Viewer("s6", "root", admin=True))) == 4


async def test_workspace_manager_sees_its_instance_and_nothing_else(db):
    await bootstrap(db, {"gl": INSTANCE, "beta": Instance(slug="beta", name="Beta", url="https://beta.test")})
    await db.execute("INSERT INTO projects (instance, gitlab_id, path, namespace_path, namespace_kind, default_branch)"
                     " VALUES ('beta', 9, 'team-a/app', 'team-a', 'group', 'main')")
    every_gl = await visible(db, Viewer("s6", "root", admin=True))
    manager = Viewer("s7", "marie", read_instances=frozenset({"gl"}))
    rows = await db.fetch(f"SELECT instance FROM projects p WHERE {manager.where('p', 1)[0]}", *manager.where("p", 1)[1])
    assert {r["instance"] for r in rows} == {"gl"} and len(rows) == len(every_gl) - 1   # the admin sees beta's project too
    # Managing beta adds beta's projects to the viewer's own GitLab memberships, and only them.
    both = Viewer("s8", "lea", namespaces=frozenset({("gl", "team-ab")}), read_instances=frozenset({"beta"}))
    assert sorted(await visible(db, both)) == ["team-a/app", "team-ab/other"]


async def test_run_lifecycle_and_reuse(db, tmp_path):
    from periskope_collector.analysis import analyse

    project_id = await db.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
    first = await runs.create(db, project_id, "main", "user", "alice")
    with pytest.raises(runs.AlreadyActive):
        await runs.create(db, project_id, "main", "user", "bob")
    ctx = context(good(), tmp_path)
    await analyse(db, ctx.gl, first, enterprise=True, sonar=ctx.sonar)
    state = await db.fetchrow("SELECT score, coverage, last_run_id, last_error FROM project_state WHERE project_id = $1", project_id)
    assert state["last_run_id"] == first and state["score"] == 100 and state["last_error"] is None
    assert await db.fetchval("SELECT count(*) FROM run_evidence WHERE run_id = $1", first) == 1
    from periskope_core.catalog import CATALOG_VERSION
    assert await db.fetchval("SELECT catalog_version FROM runs WHERE id = $1", first) == CATALOG_VERSION

    second = await runs.create(db, project_id, "main", "nightly", None)
    calls = ctx.gl.calls
    await analyse(db, ctx.gl, second, enterprise=True, sonar=ctx.sonar)
    row = await db.fetchrow("SELECT status, reused_from, gitlab_calls, results FROM runs WHERE id = $1", second)
    # The same SonarQube analysis: its checks are taken over too.
    assert row["results"]["sonar.metrics"].get("reused") and row["results"]["repo.gitignore"].get("reused")
    # Same commit and settings: commit checks reused, no copy of the evidence, fewer calls.
    assert row["status"] == "succeeded" and row["reused_from"] == first
    assert await db.fetchval("SELECT count(*) FROM run_evidence WHERE run_id = $1", second) == 0
    # Project, report types, approvals, tokens: what the live checks read again.
    # Plus what the supply-chain and organisation checks read again: the last pipelines' jobs, their three reports, the group's security
    # project, the merged MRs' pipelines, the rebuild report.
    # 13: the security policies are read again, a policy added since makes the scanners judged again at the same commit.
    assert row["gitlab_calls"] == ctx.gl.calls - calls <= 13

    # Seen on the lab: a fixed check must not keep its stale result because the commit did not move.
    from periskope_collector import analysis
    analysis.ENGINE_VERSION = "another-engine"
    try:
        third = await runs.create(db, project_id, "main", "nightly", None)
        await analyse(db, ctx.gl, third, enterprise=True, sonar=ctx.sonar)
        results = await db.fetchval("SELECT results FROM runs WHERE id = $1", third)
        assert not results["repo.gitignore"].get("reused") and results["repo.gitignore"]["engine"] == "another-engine"
    finally:
        analysis.ENGINE_VERSION = analysis.engine_version()


async def test_scanner_waiting_for_its_first_pipeline_is_judged_again(db, tmp_path):
    from periskope_collector.analysis import analyse

    project_id = await db.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
    data = good()
    data["ran"] = ["test"]
    ctx = context(data, tmp_path)
    first = await runs.create(db, project_id, "main", "user", "alice")
    await analyse(db, ctx.gl, first, enterprise=True, sonar=ctx.sonar)
    assert (await db.fetchval("SELECT results FROM runs WHERE id = $1", first))["gitlab.sast"]["status"] == "fail"
    ctx = context(good(), tmp_path)
    second = await runs.create(db, project_id, "main", "nightly", None)
    await analyse(db, ctx.gl, second, enterprise=True, sonar=ctx.sonar)
    results = await db.fetchval("SELECT results FROM runs WHERE id = $1", second)
    # Same commit: only what was waiting for a pipeline is read again.
    assert results["gitlab.sast"]["status"] == "pass" and not results["gitlab.sast"].get("reused") and results["repo.gitignore"].get("reused")
    # The pass becomes the reference: the next run at this commit reads nothing again.
    assert await db.fetchval("SELECT reused_from FROM runs WHERE id = $1", second) is None
    third = await runs.create(db, project_id, "main", "nightly", None)
    await analyse(db, ctx.gl, third, enterprise=True, sonar=ctx.sonar)
    assert (await db.fetchval("SELECT results FROM runs WHERE id = $1", third))["gitlab.sast"].get("reused")


async def test_failed_source_keeps_last_score(db, tmp_path):
    from periskope_collector.analysis import analyse

    project_id = await db.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
    data = good()
    run = await runs.create(db, project_id, "main", "user", "alice")
    await analyse(db, context(data, tmp_path).gl, run, enterprise=True)
    data["project"] = None
    broken = await runs.create(db, project_id, "main", "user", "alice")
    await analyse(db, context(data, tmp_path).gl, broken, enterprise=True)
    state = await db.fetchrow("SELECT score, last_error FROM project_state WHERE project_id = $1", project_id)
    assert state["score"] == 100 and "introuvable" in state["last_error"]


@pytest.fixture
def client(db, database_url, monkeypatch):
    from fastapi.testclient import TestClient
    from periskope_api import app as api

    monkeypatch.setenv("PERISKOPE_DATABASE_URL", database_url)
    monkeypatch.setenv("PERISKOPE_VALKEY_URL", os.environ.get("PERISKOPE_TEST_VALKEY_URL", "redis://localhost:56379"))
    for k in ("OIDC_ISSUER", "OIDC_CLIENT_ID"):
        monkeypatch.setenv(f"PERISKOPE_{k}", "https://kc.test/realms/x" if k == "OIDC_ISSUER" else "periskope")
    who = {"v": None}
    api.app.dependency_overrides[api.current] = lambda: who["v"]
    with TestClient(api.app) as c:
        c.who = who
        yield c
    api.app.dependency_overrides.clear()


def test_reused_run_shows_the_evidence_of_its_source(client, database_url):
    import asyncio

    from periskope_db import connect

    async def seed():
        pool = await connect(database_url)
        await pool.execute("SELECT periskope_partitions(current_date - 3, 3)")
        project_id = await pool.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")

        async def run(days_ago, reused_from=None, status="succeeded"):
            return await pool.fetchval(
                "INSERT INTO runs (project_id, branch, trigger, status, created_at, reused_from, referential_version)"
                " VALUES ($1, 'main', 'nightly', $2, now() - make_interval(days => $3), $4, '5.0.2') RETURNING id",
                project_id, status, days_ago, reused_from)
        source, purged = await run(3), await run(30)
        await pool.execute("INSERT INTO run_evidence (run_id, created_at, evidence) VALUES ($1, now() - interval '3 days', '{\"k\": 1}')", source)
        ids = source, await run(0, source), await run(0, purged), await run(0, status="failed")
        await pool.close()
        return ids
    source, reused, reuses_purged, failed = asyncio.run(seed())

    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    # Seen on 1.10.0: a run reusing an analysis of more than a day showed no evidence at all.
    assert client.get(f"/api/v1/runs/{reused}/evidence").json() == {"evidence": {"k": 1}, "source_run_id": source, "purged": False}
    assert client.get(f"/api/v1/runs/{source}/evidence").json()["evidence"] == {"k": 1}
    # Past the retention the evidence is gone, and the answer says so; a failed run simply never had one.
    assert client.get(f"/api/v1/runs/{reuses_purged}/evidence").json()["purged"] is True
    assert client.get(f"/api/v1/runs/{failed}/evidence").json() == {"evidence": None, "source_run_id": failed, "purged": False}


def test_malformed_input_is_a_client_error(client):
    import base64

    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    by_name = base64.urlsafe_b64encode(json.dumps(["app", 1]).encode()).decode()
    # Seen on 1.10.0: each of these was a 500 in text/plain.
    for url in ("/api/v1/admin/audit?action=%00", "/api/v1/projects?instance=%00", "/api/v1/projects?namespace=%00", "/api/v1/projects?q=%00",
                "/api/v1/vulnerabilities?q=%00", "/api/v1/projects/gl/%00", "/api/v1/cves/CVE-2022-1471%00/context",
                f"/api/v1/projects?sort=score&cursor={by_name}", "/api/v1/vulnerabilities/by-project?offset=9223372036854775808",
                "/api/v1/runs/999999999999999999999"):
        answer = client.get(url)
        assert answer.status_code in (400, 404, 422) and answer.headers["content-type"] == "application/problem+json", url
    # What already worked keeps working; and personal data is never cached nor sniffed.
    assert all(client.get(f"/api/v1/projects?q={c}").status_code == 200 for c in ("%01", "%1f", "%7f", "%C3%A9"))
    # A misspelt filter is refused, not ignored: ignored, it widened the answer without a word.
    for url in ("/api/v1/projects?environment=test", "/api/v1/groups?instance=gl", "/api/v1/runs/1/diff?base=2", "/api/v1/projects/export.csv?sort=score",
                "/api/v1/cert/queue?status=nope", "/api/v1/admin/audit?offset=3"):
        refused = client.get(url)
        assert refused.status_code == 422 and "paramètre inconnu" in refused.json()["detail"], url
    headers = client.get("/api/v1/projects").headers
    assert headers["cache-control"] == "no-store" and headers["x-content-type-options"] == "nosniff"
    assert client.get(f"/api/v1/projects?sort=name&cursor={by_name}").status_code == 200
    assert client.get("/api/v1/vulnerabilities/by-project?offset=9223372036854775807").status_code == 200


def test_measured_means_last_analysis_succeeded(client, database_url):
    import asyncio

    from periskope_db import connect

    async def seed():
        pool = await connect(database_url)
        for gitlab_id, score, error in ((7, 80, None), (8, 40, "boom")):
            project_id = await pool.fetchval("SELECT id FROM projects WHERE gitlab_id = $1", gitlab_id)
            run = await pool.fetchval("INSERT INTO runs (project_id, branch, trigger, status, referential_version) VALUES ($1, 'main', 'nightly',"
                                      " $2, '5.0.2') RETURNING id", project_id, "failed" if error else "succeeded")
            await pool.execute("INSERT INTO project_state (project_id, score, coverage, last_run_id, last_error) VALUES ($1, $2, 100, $3, $4)"
                               " ON CONFLICT (project_id) DO UPDATE SET score = $2, last_run_id = $3, last_error = $4", project_id, score, run, error)
        await pool.close()
    asyncio.run(seed())

    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}))
    async def practices():
        pool = await connect(database_url)
        from periskope_core.referential import ACTIVITIES
        a = next(iter(ACTIVITIES.values()))
        await pool.execute("UPDATE project_state SET statuses = $1, by_dimension = $2 WHERE last_run_id IS NOT NULL", {a.name: {"status": "not_implemented"}}, {a.dimension: 40})
        await pool.close()
    asyncio.run(practices())
    summary = client.get("/api/v1/projects/summary").json()
    # The practices, the profile and « À surveiller » are those of the measured projects too: a failed analysis is counted once, in « Non mesurés ».
    assert summary["practices"]["projects"] == 1 and [g["measured"] for g in summary["gaps"]] in ([], [1]) and [x["path"] for x in summary["lowest"]] == ["team-a/app"]
    assert sum(r["projects"] for r in client.get("/api/v1/groups/heatmap?instance=gl").json()["rows"]) == 1
    # Seen on 1.10.0: « 238 analysés sur 238 » next to « 114 non mesurés ». A failed last analysis keeps its old score, but measures nothing.
    assert (summary["total"], summary["analysed"], summary["measured"], summary["unmeasured"], summary["score"]) == (2, 2, 1, 1, 80)
    assert summary["measured"] + summary["unmeasured"] == summary["total"] and summary["low"] == 0
    groups = {g["path"]: g for g in client.get("/api/v1/groups").json()}
    assert (groups["team-a"]["measured"], groups["team-a"]["score_sum"]) == (1, 80) and groups["team-a/sub"]["measured"] == 0


def test_scores_of_two_catalogues_are_not_comparable(client, database_url):
    import asyncio

    from periskope_core.catalog import CATALOG_VERSION
    from periskope_db import connect

    async def seed():
        pool = await connect(database_url)
        project_id = await pool.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
        ids = []
        for catalog in (None, CATALOG_VERSION, CATALOG_VERSION):   # None: a run from before the catalogue was recorded
            ids.append(await pool.fetchval(
                "INSERT INTO runs (project_id, branch, trigger, status, referential_version, results, score, catalog_version, finished_at)"
                " VALUES ($1, 'main', 'nightly', 'succeeded', '5.0.2', '{}', 50, $2, now()) RETURNING id", project_id, catalog))
        await pool.close()
        return ids
    old, new, newer = asyncio.run(seed())
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    # Seen on 1.10.0: 54 then 74 checks under one referential version, and the diff said nothing.
    assert client.get(f"/api/v1/runs/{new}/diff?against={old}").json()["comparable"] is False
    same = client.get(f"/api/v1/runs/{newer}/diff?against={new}").json()
    assert same["comparable"] is True and same["after"]["catalog_version"] == CATALOG_VERSION
    assert client.get(f"/api/v1/runs/{old}").json()["catalog_version"] is None


def test_api_scope_and_launch_rules(client):
    sub = f"s-{uuid.uuid4().hex}"  # the hourly quota lives in Valkey, across test sessions
    client.who["v"] = Viewer(sub, "alice", namespaces=frozenset({("gl", "team-a")}))
    paths = [p["path"] for p in client.get("/api/v1/projects").json()["items"]]
    # A tampered cursor is a bad request, not a crash.
    assert all(client.get(f"/api/v1/projects?cursor={c}").status_code == 400 for c in ("xx", "NQ==", "W10="))
    summary = client.get("/api/v1/projects/summary").json()
    assert summary["total"] == len(paths) and isinstance(summary["dimensions"], dict)
    assert all(g["missing"] <= g["measured"] for g in summary["gaps"]) and len(summary["lowest"]) <= 3
    # The environment is a GitLab topic (prod, test, dev); "none" is a project carrying none of them. The counts ignore the filter.
    assert summary["envs"] == {"prod": 1, "test": 0, "dev": 1, "none": 0, "total": 2}
    assert [p["path"] for p in client.get("/api/v1/projects?env=prod").json()["items"]] == ["team-a/app"]
    dev = client.get("/api/v1/projects/summary?env=dev").json()
    assert dev["total"] == 1 and dev["envs"]["prod"] == 1
    assert client.get("/api/v1/projects?env=none").json()["items"] == [] and client.get("/api/v1/projects?env=staging").status_code == 422
    assert [i["slug"] for i in client.get("/api/v1/instances").json()] == ["gl"]
    client.who["v"] = Viewer(sub, "nobody")
    assert client.get("/api/v1/instances").json() == [] and client.get("/api/v1/groups").json() == []
    assert client.get("/api/v1/projects/summary").json()["total"] == 0
    client.who["v"] = Viewer(sub, "alice", namespaces=frozenset({("gl", "team-a")}))
    groups = client.get("/api/v1/groups").json()
    assert {(g["instance"], g["path"]) for g in groups} == {("gl", "team-a"), ("gl", "team-a/sub")}
    assert client.get("/api/v1/projects/summary?instance=gl&namespace=team-a/sub").json()["total"] == 1
    assert client.get("/api/v1/projects/summary?instance=gl&namespace=team-a").json()["total"] == 2
    assert paths == ["team-a/app", "team-a/sub/lib"]
    hidden = client.get("/api/v1/projects/gl/team-ab/other")
    assert hidden.status_code == 404 and hidden.headers["content-type"] == "application/problem+json"
    assert client.post("/api/v1/projects/gl/team-a/app/runs", json={}).status_code == 403

    client.who["v"] = Viewer(sub, "alice", namespaces=frozenset({("gl", "team-a")}), maintains=frozenset({("gl", "team-a")}))
    # Valkey outlives a test session: a fresh key, or a cached answer from a previous run comes back.
    key = uuid.uuid4().hex
    first = client.post("/api/v1/projects/gl/team-a/app/runs", json={}, headers={"Idempotency-Key": key})
    assert first.status_code == 202
    assert client.post("/api/v1/projects/gl/team-a/app/runs", json={}, headers={"Idempotency-Key": key}).json() == first.json()
    again = client.post("/api/v1/projects/gl/team-a/app/runs", json={})
    assert again.status_code == 409 and again.json()["id"] == first.json()["id"]
    from periskope_api import app as api

    async def branches(project, fresh=False):
        return [{"name": "main", "default": True, "protected": True, "committed_at": "2026-10-28T10:00:00Z"},
                {"name": "feat/login", "default": False, "protected": False, "committed_at": "2026-10-28T11:00:00Z"}]
    api.branches_of = branches
    assert [b["name"] for b in client.get("/api/v1/projects/gl/team-a/app/branches?q=log").json()] == ["feat/login"]
    unknown = client.post("/api/v1/projects/gl/team-a/app/runs", json={"branch": "feat/x"})
    assert unknown.status_code == 422 and "feat/x" in unknown.json()["detail"]
    assert client.post("/api/v1/projects/gl/team-a/app/runs", json={"branch": "feat/login"}).status_code == 202
    assert client.get(f"/api/v1/runs/{first.json()['id']}").json()["status"] == "queued"
    project = client.get("/api/v1/projects/gl/team-a/app").json()
    assert project["active_run"] == first.json()["id"] and project["can_launch"]


def test_every_sort_pages_to_the_end(client, db):
    """Keyset paging, one project a page: ties on the sort key and projects without one (never analysed) are each served once."""
    import asyncio

    async def seed():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        await pool.execute(
            "INSERT INTO project_state (project_id, score, last_success_at) SELECT id, CASE WHEN gitlab_id < 9 THEN 40 END,"
            " CASE WHEN gitlab_id < 9 THEN '2026-11-01 10:00:00.123456+00'::timestamptz END FROM projects")
        await pool.close()
    asyncio.run(seed())
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    for sort in ("name", "score", "last_run"):
        orders = {}
        for direction in ("asc", "desc"):
            seen, cursor = [], ""
            while cursor is not None:
                page = client.get(f"/api/v1/projects?sort={sort}&dir={direction}&limit=1&cursor={cursor}").json()
                seen += [p["path"] for p in page["items"]]
                cursor = page["next_cursor"]
            whole = [p["path"] for p in client.get(f"/api/v1/projects?sort={sort}&dir={direction}&limit=200").json()["items"]]
            assert seen == whole and sorted(seen) == sorted(path for _, path, _ in PROJECTS), (sort, direction)
            orders[direction] = seen
        if sort == "name":  # the name shown, the path's last segment
            names = [p.rsplit("/", 1)[-1].lower() for p in orders["asc"]]
            assert names == sorted(names) == ["app", "lib", "other", "x"] and orders["desc"] == orders["asc"][::-1]
    # Ties keep the id order and projects without a key come last, whichever the direction.
    assert orders["asc"][-1] == orders["desc"][-1]


def test_rights_still_being_read_are_said_then_served(client, monkeypatch):
    """A first sign-in: until the collector has written the memberships, the API says which instances are still read."""
    import asyncio
    import json

    import redis
    from periskope_api import app as api
    from periskope_api import auth

    sub = f"s-{uuid.uuid4().hex}"

    class Keycloak:
        async def claims(self, authorization):
            return {"sub": sub, "preferred_username": "alice", "iat": 1, "exp": 2}

        def role(self, claims):
            return "viewer"

    api.app.dependency_overrides.clear()
    monkeypatch.setitem(api.state, "verifier", Keycloak())
    monkeypatch.setattr(auth, "MEMBERSHIP_WAIT_S", 0.2)
    valkey = redis.Redis.from_url(os.environ["PERISKOPE_VALKEY_URL"])

    async def last_login():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        try:
            return await pool.fetchval("SELECT last_login FROM users WHERE sub = $1", sub)
        finally:
            await pool.close()

    try:
        me = client.get("/api/v1/me").json()
        assert me["pending"] == ["gl"] and me["namespaces"] == []
        signed_in = asyncio.run(last_login())
        # Nothing is shown meanwhile, and that incomplete scope is not kept for the next call.
        assert client.get("/api/v1/projects").json()["items"] == []
        assert not [k for k in api.state.get("viewers", {}) if k[0] == sub]
        # Asked again while waiting, the sign-in is not written again.
        assert asyncio.run(last_login()) == signed_in
        # The collector's answer, as resolve_memberships writes it.
        valkey.set(f"members:{sub}:gl", json.dumps({"groups": ["team-a"], "projects": []}), ex=900)
        me = client.get("/api/v1/me").json()
        assert me["pending"] == [] and me["namespaces"] == ["gl:team-a"]
        assert [p["path"] for p in client.get("/api/v1/projects").json()["items"]] == ["team-a/app", "team-a/sub/lib"]
        assert [k for k in api.state["viewers"] if k[0] == sub]
    finally:
        # No collector runs here: the job asked for stays in the queue.
        valkey.delete(f"members:{sub}:gl", f"arq:job:members:{sub}:gl")
        valkey.zrem("collect:gl", f"members:{sub}:gl")


async def test_sync_projects_applies_exclusions(db, tmp_path):
    import httpx
    from periskope_clients.gitlab import GitLab
    from periskope_collector.sync import sync_projects

    def p(pid, path, kind="group", **kw):
        ns = path.rsplit("/", 1)[0]
        return {"id": pid, "path_with_namespace": path, "namespace": {"full_path": ns, "kind": kind}, "default_branch": "main",
                "archived": False, "empty_repo": False, "last_activity_at": "2026-10-27T10:00:00Z", **kw}

    listing = [p(7, "team-a/app", topics=["Prod", "python"]), p(8, "team-a/sub/lib"), p(11, "team-a/old", archived=True), p(12, "team-a/empty", default_branch=None),
               p(13, "team-a/sandbox/try"), p(14, "team-a/going", marked_for_deletion_on="2026-12-10"),
               p(15, "team-a/sub-deletion_scheduled-42/lib")]
    gl = GitLab("https://gitlab.test", tmp_path / "t", transport=httpx.MockTransport(lambda r: httpx.Response(200, json=listing)))
    (tmp_path / "t").write_text("x")
    instance = INSTANCE.model_copy(update={"excluded_namespaces": ["team-a/sandbox"]})
    result = await sync_projects(db, gl, instance)
    rows = {r["path"]: (r["enabled"], r["excluded_reason"]) for r in await db.fetch("SELECT path, enabled, excluded_reason FROM projects")}
    assert rows["team-a/app"] == (True, None)
    # Topics are kept lower-cased: prod, test and dev tell the environment whatever their case in GitLab.
    assert await db.fetchval("SELECT topics FROM projects WHERE path = 'team-a/app'") == ["prod", "python"]
    assert await db.fetchval("SELECT topics FROM projects WHERE path = 'team-a/sub/lib'") == []
    assert rows["team-a/old"] == (False, "projet archivé")
    assert rows["team-a/empty"] == (False, "projet vide")
    assert rows["team-a/sandbox/try"] == (False, "namespace exclu")
    assert rows["team-a/going"] == rows["team-a/sub-deletion_scheduled-42/lib"] == (False, "suppression programmée dans GitLab")
    # Projects no longer listed are disabled, their history kept.
    assert rows["team-ab/other"] == (False, "supprimé ou sorti des groupes suivis")
    assert result["seen"] == 7

    # A listing cut short (page limit reached) retires none of the projects it did not reach.
    async def cut(*a, **kw):
        return [p(7, "team-a/app")], True
    gl.pages = cut
    assert (await sync_projects(db, gl, instance))["truncated"]
    assert await db.fetchval("SELECT enabled FROM projects WHERE path = 'team-a/sub/lib'")

    # A project deleted then created again at the same path, and two projects that swapped paths: the sync goes through.
    async def recreated(*a, **kw):
        return [p(21, "team-a/app"), p(8, "team-a/old"), p(11, "team-a/sub/lib")], False
    gl.pages = recreated
    await sync_projects(db, gl, instance)
    rows = {r["gitlab_id"]: (r["path"], r["enabled"]) for r in await db.fetch("SELECT gitlab_id, path, enabled FROM projects WHERE gitlab_id IN (7, 8, 11, 21)")}
    assert rows[21] == ("team-a/app", True) and rows[8] == ("team-a/old", True) and rows[11] == ("team-a/sub/lib", True)
    assert rows[7][1] is False and rows[7][0] != "team-a/app"


async def test_sync_follows_every_root_group(db, tmp_path):
    import httpx
    from periskope_clients.gitlab import GitLab
    from periskope_collector.sync import sync_projects

    roots = ["team-a"]
    listings = {"team-a": [7], "new-root": [31], "sandbox": [32]}

    def gitlab(request):
        path = request.url.path.removeprefix("/api/v4")
        if path == "/groups":
            assert request.url.params["top_level_only"] == "true"
            return httpx.Response(200, json=[{"full_path": r} for r in roots])
        root = path.split("/")[2]
        if root not in listings:
            return httpx.Response(404)
        return httpx.Response(200, json=[{"id": i, "path_with_namespace": f"{root}/p{i}", "namespace": {"full_path": root, "kind": "group"},
                                          "default_branch": "main"} for i in listings[root]])

    (tmp_path / "t").write_text("x")
    gl = GitLab("https://gitlab.test", tmp_path / "t", transport=httpx.MockTransport(gitlab))
    instance = INSTANCE.model_copy(update={"tracked_namespaces": ["*"], "excluded_namespaces": ["sandbox"]})
    assert (await sync_projects(db, gl, instance))["seen"] == 1
    # A root group created after the deployment: the next sync takes it, no values to edit. An excluded one is not even read.
    roots += ["new-root", "sandbox"]
    assert (await sync_projects(db, gl, instance))["seen"] == 2
    assert await db.fetchval("SELECT enabled FROM projects WHERE path = 'new-root/p31'")
    assert await db.fetchval("SELECT count(*) FROM projects WHERE path LIKE 'sandbox/%'") == 0
    # Deleted between the listing and its read: skipped, and nothing is retired on its account.
    roots.append("gone")
    result = await sync_projects(db, gl, instance)
    assert result["truncated"] and result["disabled"] == 0


def test_scope_api(client, db, tmp_path):
    import asyncio

    from periskope_collector.analysis import analyse
    from periskope_core.catalog import CATALOG_VERSION

    async def analysed():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        project_id = await pool.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
        run = await runs.create(pool, project_id, "main", "user", "alice")
        ctx = context(good(), tmp_path)
        await analyse(pool, ctx.gl, run, enterprise=True, sonar=ctx.sonar)
        # An older, better analysis: the project now counts as declining over 30 days.
        await pool.execute("INSERT INTO runs (project_id, branch, trigger, status, score, created_at, referential_version, catalog_version)"
                           " VALUES ($1, 'main', 'nightly', 'succeeded', 100, now() - interval '40 days', '5.0.2', $2)", project_id, CATALOG_VERSION)
        await pool.close()
    asyncio.run(analysed())

    member = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}), maintains=frozenset({("gl", "team-a")}))
    client.who["v"] = member
    item = {"target": "activity", "target_id": "Version control", "decision": "excluded", "reason": "dépôt miroir"}
    assert client.put("/api/v1/scope", json={"items": [item]}).status_code == 403  # organisation level: admins only
    assert client.put("/api/v1/scope", json={"instance": "gl", "project": "team-a/app", "items": [{**item, "reason": "x"}]}).status_code == 422
    assert client.put("/api/v1/scope", json={"instance": "gl", "project": "team-a/app", "items": [item]}).status_code == 200
    project = client.get("/api/v1/projects/gl/team-a/app").json()
    assert project["statuses"]["Version control"]["status"] == "out_of_scope"
    rows = {(r["target"], r["target_id"]): r for r in client.get("/api/v1/scope?instance=gl&project=team-a/app").json()}
    assert rows[("activity", "Version control")]["level"] == "projet" and not rows[("activity", "Version control")]["inherited"]
    assert client.delete("/api/v1/scope/Version control?target=activity&instance=gl&project=team-a/app").status_code == 204
    assert client.get("/api/v1/projects/gl/team-a/app").json()["statuses"]["Version control"]["status"] == "implemented"

    async def audited():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        rows = await pool.fetch("SELECT action, target FROM audit_log WHERE actor = 'alice' AND action LIKE 'scope.%' ORDER BY at DESC LIMIT 2")
        await pool.close()
        return {r["action"]: r["target"] for r in rows}
    # The decision and its withdrawal name the same target, instance included.
    assert asyncio.run(audited()) == dict.fromkeys(("scope.put", "scope.delete"), "gl:team-a/app/activity:Version control")

    # An evidence set aside on the project shows as such on that project's evidence, not on the organisation's catalogue.
    check = client.get("/api/v1/checks").json()[0]["id"]
    aside = {"target": "check", "target_id": check, "decision": "excluded", "reason": "couvert par un autre outil"}
    assert client.put("/api/v1/scope", json={"instance": "gl", "project": "team-a/app", "items": [aside]}).status_code == 200
    mine = {c["id"]: c["scope"] for c in client.get("/api/v1/checks?instance=gl&project=team-a/app").json()}
    assert mine[check]["decision"] == "excluded"
    assert {c["id"]: c["scope"] for c in client.get("/api/v1/checks").json()}[check] is None
    assert client.delete(f"/api/v1/scope/{check}?target=check&instance=gl&project=team-a/app").status_code == 204
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "bob", namespaces=frozenset({("gl", "team-b")}))
    assert client.get("/api/v1/checks?instance=gl&project=team-a/app").status_code == 404  # existence is information
    client.who["v"] = member
    summary = client.get("/api/v1/projects/summary").json()
    assert "Version control" not in [g["activity"] for g in summary["gaps"]]
    assert [r["path"] for r in summary["lowest"]] and all(g["level"] <= 3 for g in summary["gaps"])

    heat = client.get("/api/v1/groups/heatmap?instance=gl&namespace=team-a").json()
    assert heat["dimensions"] and {r["key"] for r in heat["rows"]} <= {"", "sub"} and heat["rows"][0]["cells"]
    assert [r["key"] for r in client.get("/api/v1/groups/heatmap").json()["rows"]] == ["gl"]
    # The overview: each child of the scope with the summary's own figures, so the cards add up to the headline.
    whole = client.get("/api/v1/projects/summary").json()
    [gl] = client.get("/api/v1/groups/overview").json()
    assert gl["key"] == "gl" and (gl["total"], gl["measured"], gl["unmeasured"], gl["foundation_missing"]) == (
        whole["total"], whole["measured"], whole["unmeasured"], whole["foundation_missing"])
    assert round(gl["score"] or 0, 3) == round(whole["score"] or 0, 3) and gl["immediate"] == whole["vulns"]["by_response"]["immediate"]
    # The list's urgent figures are the card's, project by project; none measured is told apart from none urgent.
    listed = client.get("/api/v1/projects").json()["items"]
    assert (sum(p["immediate"] for p in listed), sum(p["overdue"] for p in listed)) == (gl["immediate"], gl["overdue"])
    assert gl["vulns_measured"] == sum(p["vulns"] is not None for p in listed)
    groups = client.get("/api/v1/groups/overview?instance=gl").json()
    assert {g["key"] for g in groups} == {"team-a"} and sum(g["total"] for g in groups) == gl["total"]
    async def dropped():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        await pool.execute("UPDATE project_state SET score = 60 WHERE project_id = (SELECT id FROM projects WHERE gitlab_id = 7)")
        await pool.close()
    asyncio.run(dropped())
    trend = client.get("/api/v1/projects/trend?instance=gl").json()
    assert [d["path"] for d in trend["declining"]] == ["team-a/app"] and trend["declining"][0]["before"] == 100
    assert client.get("/api/v1/projects/trend?instance=gl&days=60").json()["declining"] == []
    # The month's move is read on the projects measured both months, not on an average whose projects changed.
    async def two_months():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        await pool.execute("DELETE FROM history_monthly")
        await pool.execute("INSERT INTO history_monthly (project_id, month, score) SELECT id, m::date, s FROM projects, (VALUES"
                           " (7, '2026-11-01', 60), (7, '2026-12-01', 50), (8, '2026-12-01', 100)) v(g, m, s) WHERE gitlab_id = g")
        await pool.execute("INSERT INTO runs (project_id, branch, trigger, status, score, created_at, referential_version, catalog_version)"
                           " SELECT id, 'main', 'nightly', 'succeeded', 100, d::timestamptz, '5.0.2', $1 FROM projects, (VALUES ('2026-11-05'), ('2026-12-05')) v(d)"
                           " WHERE gitlab_id = 7", CATALOG_VERSION)
        await pool.close()
    asyncio.run(two_months())
    trend = client.get("/api/v1/projects/trend?instance=gl").json()
    assert (trend["change"]["since"], trend["change"]["delta"], trend["change"]["projects"]) == ("2026-11-01", -10, 1)
    before = client.get("/api/v1/projects/summary?instance=gl").json()
    assert (before["compared"], before["declining"]) == (1, 1)

    # The same drop against another check catalogue is no drop: an upgrade that retires checks moves scores without anybody moving.
    async def catalogue(version, was):
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        await pool.execute("UPDATE runs SET catalog_version = $1 WHERE catalog_version = $2 AND created_at < now() - interval '1 day'", version, was)
        await pool.close()
    asyncio.run(catalogue("retired", CATALOG_VERSION))
    trend = client.get("/api/v1/projects/trend?instance=gl").json()
    after = client.get("/api/v1/projects/summary?instance=gl").json()
    assert trend["declining"] == [] and trend["change"] is None and (after["compared"], after["declining"]) == (0, 0)
    assert client.get("/api/v1/projects?trend=down").json()["items"] == []
    asyncio.run(catalogue(CATALOG_VERSION, "retired"))
    flat = client.get("/api/v1/projects/export.csv?instance=gl").text.lstrip("\ufeff").splitlines()
    assert flat[0].startswith("instance;groupe;projet;environnement") and {tuple(line.split(";")[2:4]) for line in flat[1:]} == {
        ("team-a/app", "prod"), ("team-a/sub/lib", "dev")}
    assert client.get("/api/v1/projects/export.csv?instance=gl&env=dev").text.count("\n") == 2
    # Seen on 1.10.0: the list's filters were ignored and the whole scope came out. The export holds what the list shows.
    for f in ("q=lib", "failed=true", "q=nothing", "below_target=true"):
        listed = {p["path"] for p in client.get(f"/api/v1/projects?instance=gl&{f}").json()["items"]}
        exported = {line.split(";")[2] for line in client.get(f"/api/v1/projects/export.csv?instance=gl&{f}").text.lstrip("\ufeff").splitlines()[1:]}
        assert exported == listed, f
    assert client.get("/api/v1/projects/export.csv?instance=gl&q=lib&detail=true").text.count("team-a/app") == 0
    detail = client.get("/api/v1/projects/export.csv?instance=gl&detail=true")
    # Dimensions and practices under the names the screens use.
    assert "attachment" in detail.headers["content-disposition"] and "Gestion de versions" in detail.text and "Version control" not in detail.text
    # Each evidence line names the analysis it comes from (id, commit, date, catalogue): what an auditor needs to check it.
    rows = list(csv.reader(io.StringIO(detail.text.lstrip("\ufeff")), delimiter=";"))
    assert rows[0][-4:] == ["analyse", "commit", "date analyse (Europe/Paris)", "catalogue"]
    assert all(r[9] and r[11] for r in rows[1:] if r[7] != "jamais analysé")
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "nobody")
    assert client.get("/api/v1/projects/export.csv").text.lstrip("\ufeff").count("\n") == 1  # header only
    assert client.get("/api/v1/groups/heatmap").json()["rows"] == [] and client.get("/api/v1/projects/trend").json()["declining"] == []
    assert client.get("/api/v1/groups/overview").json() == []


async def test_dormant_projects_are_spaced_when_the_instance_asks(db):
    from datetime import UTC, datetime, timedelta

    project_id = await db.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
    async with db.acquire() as conn:
        assert await runs.next_due(conn, project_id) - datetime.now(UTC) < timedelta(days=1)
        await conn.execute("UPDATE gitlab_instances SET space_dormant = true")
        await conn.execute("UPDATE projects SET last_activity_at = now() - interval '20 days' WHERE id = $1", project_id)
        assert timedelta(days=6) < await runs.next_due(conn, project_id) - datetime.now(UTC) < timedelta(days=7)
        await conn.execute("UPDATE projects SET last_activity_at = now() - interval '1 year' WHERE id = $1", project_id)
        assert timedelta(days=29) < await runs.next_due(conn, project_id) - datetime.now(UTC) < timedelta(days=30)
        await conn.execute("UPDATE gitlab_instances SET space_dormant = false")


def test_admin_routes(client):
    import asyncio
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}))
    # Not even told the area exists: the same answer as a route that does not exist.
    refused, missing = client.get("/api/v1/admin/overview"), client.get("/api/v1/admin/nothing-here")
    assert refused.status_code == missing.status_code == 404 and refused.json() == missing.json()
    # Nor by a filter that route does not know, nor by a final slash.
    for url in ("/api/v1/admin/audit?zz=1", "/api/v1/cert/queue?zz=1", "/api/v1/admin/overview/"):
        assert client.get(url, follow_redirects=False).json() == missing.json(), url
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    overview = client.get("/api/v1/admin/overview").json()
    assert overview["instances"][0]["slug"] == "gl" and overview["instances"][0]["tracked"] == 4
    assert client.put("/api/v1/admin/settings", json={"catch_up_at": "25:00"}).status_code == 422
    assert client.put("/api/v1/admin/settings", json={"catch_up_at": "02:15", "on_demand_per_hour": 5}).json()["catch_up_at"] == "02:15"
    assert client.get("/api/v1/admin/settings").json()["changed"]["catch_up_at"]["updated_by"] == "root"
    assert client.get("/api/v1/admin/audit?action=settings").json()["items"][0]["after"] == {"catch_up_at": "02:15", "on_demand_per_hour": 5}
    client.put("/api/v1/admin/settings", json={"catch_up_at": "01:00", "on_demand_per_hour": 10})
    # A more urgent response never gets the longer deadline.
    refused = client.put("/api/v1/admin/settings", json={"sla_immediate_days": 40})
    assert refused.status_code == 422 and "restent dans l'ordre" in refused.json()["detail"]

    # Late: a project the night's review missed, not one due earlier today, which the coming night takes.
    async def due(hours):
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        await pool.execute("INSERT INTO project_state (project_id, next_due_at) SELECT id, now() - make_interval(hours => $1) FROM projects WHERE gitlab_id = 7"
                           " ON CONFLICT (project_id) DO UPDATE SET next_due_at = excluded.next_due_at", hours)
        await pool.close()
        return client.get("/api/v1/admin/overview").json()["instances"][0]["oldest_overdue"]
    assert asyncio.run(due(0)) is None and asyncio.run(due(31)) is not None
    asyncio.run(due(-24))

    # « Analyser tout »: one job per tracked project of the instance, which the collector runs as the admin's request.
    import redis

    valkey = redis.Redis.from_url(os.environ["PERISKOPE_VALKEY_URL"])
    assert client.post("/api/v1/admin/instances/nowhere/analyse").status_code == 404
    assert client.post("/api/v1/admin/instances/gl/analyse").json() == {"queued": 4, "projects": 4}
    jobs = [j for j in valkey.zrange("collect:gl", 0, -1) if j.startswith(b"all:")]
    try:
        assert len(jobs) == 4
        assert client.get("/api/v1/admin/audit?action=instance.analyse").json()["items"][0]["after"] == {"projects": 4}
    finally:
        valkey.zrem("collect:gl", *jobs)
        valkey.delete(*[b"arq:job:" + j for j in jobs])

    # « Vérifier les jetons »: one job on the instance's queue, a second click before it runs adds nothing.
    assert client.post("/api/v1/admin/instances/nowhere/tokens").status_code == 404
    try:
        assert client.post("/api/v1/admin/instances/gl/tokens").json() == {"queued": True}
        assert client.post("/api/v1/admin/instances/gl/tokens").json() == {"queued": False}
        assert valkey.zscore("collect:gl", b"tokens:gl") is not None
        assert client.get("/api/v1/admin/audit?action=instance.tokens").json()["items"][0]["target"] == "gl"
    finally:
        valkey.zrem("collect:gl", b"tokens:gl")
        valkey.delete(b"arq:job:tokens:gl")

    # The scheduler's keys: never tried yet, then as it wrote them; « Vérifier » leaves it a request its next loop takes.
    assert client.get("/api/v1/admin/overview").json()["sources"] is None
    valkey.set("scheduler:tokens", json.dumps({"checked_at": "2026-12-14T08:00:00Z", "sources": [{"source": "dependency-track", "host": "dt.test", "state": "refused"}]}))
    try:
        assert client.get("/api/v1/admin/overview").json()["sources"]["sources"][0]["state"] == "refused"
        assert client.post("/api/v1/admin/sources/check").json() == {"queued": True} and valkey.exists("scheduler:tokens:asked")
        assert client.get("/api/v1/admin/audit?action=sources.check").json()["items"][0]["actor"] == "root"
    finally:
        valkey.delete("scheduler:tokens", "scheduler:tokens:asked")

    # A bulk decision writes many rows at the same instant: paging one row at a time still serves each of them once.
    async def bulk():
        from datetime import UTC, datetime

        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        # The audit partitions start at the current month: the same instant, taken now.
        at = datetime.now(UTC).replace(microsecond=0)
        await pool.executemany("INSERT INTO audit_log (at, actor, action, target) VALUES ($1, 'root', 'page.test', $2)",
                               [(at, f"organisation/check:c{i}") for i in range(3)])
        await pool.close()
    asyncio.run(bulk())
    seen, cursor = [], {}
    while True:
        page = client.get("/api/v1/admin/audit", params={"action": "page.test", "limit": 1, **cursor}).json()
        seen += [x["target"] for x in page["items"]]
        if not page["next_before"]:
            break
        cursor = {"before": page["next_before"], "before_target": page["next_target"]}
    assert sorted(seen) == [f"organisation/check:c{i}" for i in range(3)]


def test_score_drop_alert_is_posted_once(database_url, tmp_path, monkeypatch):
    import asyncio

    import httpx
    import respx
    from periskope_scheduler import app as scheduler

    (tmp_path / "periskope-alerts").mkdir()
    (tmp_path / "periskope-alerts" / "url").write_text("https://chat.example.org/hooks/abc\n")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("PERISKOPE_PUBLIC_URL", "https://periskope.example.org")

    class Keys:
        def __init__(self):
            self.seen = set()

        async def set(self, key, value, nx=False, ex=None):
            if nx and key in self.seen:
                return None
            self.seen.add(key)
            return True

        async def delete(self, key):
            self.seen.discard(key)

    async def scenario():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        pid = await pool.fetchval("INSERT INTO projects (instance, gitlab_id, path, namespace_path, namespace_kind, default_branch)"
                                  " VALUES ('gl', 9901, 'team-z/api', 'team-z', 'group', 'main') RETURNING id")
        # The second drop, 70 to 30, comes with another check catalogue: no alert.
        for score, ago, catalog in ((90, "2 days", "a"), (70, "2 hours", "a"), (30, "1 hour", "b")):
            await pool.execute("INSERT INTO runs (project_id, branch, trigger, status, score, created_at, finished_at, referential_version, catalog_version)"
                               f" VALUES ($1, 'main', 'nightly', 'succeeded', $2, now() - interval '{ago}', now() - interval '{ago}', '5.0.2', $3)", pid, score, catalog)
        scheduler.state.update(db=pool, arq=Keys())
        with respx.mock:
            route = respx.post("https://chat.example.org/hooks/abc").mock(return_value=httpx.Response(200))
            await scheduler.alerts()
            await scheduler.alerts()  # already sent: not posted again
        await pool.close()
        return route

    route = asyncio.run(scenario())
    # The session database is shared: rows other modules left (a critical CVE, a stale source, their own drops) post alerts of
    # their own to the same webhook. Only this project's drop is under test, and it must be posted exactly once.
    props = [(c, json.loads(c.request.content)["props"]) for c in route.calls]
    ours = [c for c, p in props if p["kind"] == "score_drop" and p["project"] == "team-z/api"]
    assert len(ours) == 1
    body = ours[0].request.content.decode()
    assert "team-z/api" in body and "90" in body and "70" in body and "https://periskope.example.org/p/gl/team-z/api" in body


def test_stuck_run_no_longer_blocks_its_project(database_url):
    import asyncio
    from datetime import timedelta

    from periskope_db import runs
    from periskope_scheduler import app as scheduler

    nightly = []

    class Queue:
        async def enqueue_job(self, name, *a, **kw):
            nightly.append(a[0] if a else None)

    async def scenario():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        pid = await pool.fetchval("INSERT INTO projects (instance, gitlab_id, path, namespace_path, namespace_kind, default_branch)"
                                  " VALUES ('gl', 9902, 'team-z/stuck', 'team-z', 'group', 'main') RETURNING id")
        # Its collector died three hours ago, mid-run.
        await pool.execute("INSERT INTO runs (project_id, branch, trigger, status, created_at, started_at, referential_version)"
                           " VALUES ($1, 'main', 'nightly', 'running', now() - interval '3 hours', now() - interval '3 hours', '5.0.2')", pid)
        scheduler.state.update(db=pool, arq=Queue())
        # Analysed yesterday afternoon, due again later today: tonight's review takes it, it does not wait for tomorrow's.
        due = await scheduler.state["db"].fetchval("SELECT date_trunc('day', now() AT TIME ZONE $1) AT TIME ZONE $1 + interval '23 hours'", str(scheduler.TZ))
        await pool.execute("INSERT INTO project_state (project_id, next_due_at) VALUES ($1, $2)", pid, due)
        await scheduler.catch_up()
        assert pid in nightly
        nightly.clear()
        await pool.execute("UPDATE project_state SET next_due_at = $2 WHERE project_id = $1", pid, due + timedelta(hours=2))
        await scheduler.catch_up()
        assert pid not in nightly  # tomorrow's
        run_id = await runs.create(pool, pid, "main", "user", "alice")  # would raise AlreadyActive before
        await pool.close()
        return run_id

    assert asyncio.run(scenario())


def test_scheduler_metrics(database_url):
    import asyncio

    from periskope_scheduler import app as scheduler

    class Redis:
        async def zcard(self, key):
            return 3 if key == "collect:gl" else 0

        async def get(self, key):
            return b"1700000000" if key == "webhook:last:gl" else None

    async def scrape():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        scheduler.state.update(db=pool, arq=Redis(), instances={"gl": INSTANCE})
        text = await scheduler.metrics()
        await pool.close()
        return text

    text = asyncio.run(scrape())
    assert 'periskope_queue_depth{instance="gl"} 3' in text
    assert 'periskope_last_webhook_age_seconds{instance="gl"}' in text
    for name in ("periskope_failed_ratio_last_hour", "periskope_reused_ratio_last_day", "periskope_runs_last_hour", "periskope_overdue_projects"):
        assert f"# TYPE {name} gauge" in text


def test_other_team_reaches_nothing(client, db, tmp_path):
    """v1 audit: every route, not only the list, must hide a sibling team's project (team-ab vs team-a) behind a 404."""
    import asyncio

    from periskope_collector.analysis import analyse

    async def analysed(gitlab_id):
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        project_id = await pool.fetchval("SELECT id FROM projects WHERE gitlab_id = $1", gitlab_id)
        # A brick, with its SBOM, of a delivered version (a DT project tagged version-livree): the inventory of level 1 is measured.
        link = f"livree-{gitlab_id}"
        await pool.execute("INSERT INTO dt_collections (uuid, name, version, active, instance) VALUES ($1, 'CMS', '5.2.0', true, 'gl')", link)
        await pool.execute("INSERT INTO dt_projects (uuid, name, version, bom_at, project_id, instance) VALUES ($1, 'app', '1.2', now(), $2, 'gl')",
                           f"dt-{gitlab_id}", project_id)
        await pool.execute("INSERT INTO dt_members (tree, project) VALUES ($1, $2)", link, f"dt-{gitlab_id}")
        run = await runs.create(pool, project_id, "main", "user", "x")
        ctx = context(good(), tmp_path)
        await analyse(pool, ctx.gl, run, enterprise=True, sonar=ctx.sonar)
        await pool.close()
        return run
    theirs, mine = asyncio.run(analysed(9)), asyncio.run(analysed(7))   # team-ab/other, team-a/app

    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}), maintains=frozenset({("gl", "team-a")}))
    for url in (f"/api/v1/runs/{theirs}", f"/api/v1/runs/{theirs}/evidence", f"/api/v1/runs/{theirs}/diff",
                f"/api/v1/runs/{mine}/diff?against={theirs}", "/api/v1/projects/gl/team-ab/other/roadmap",
                "/api/v1/projects/gl/team-ab/other/runs", "/api/v1/projects/gl/team-ab/other/branches",
                "/api/v1/scope?instance=gl&project=team-ab/other"):
        assert client.get(url).status_code == 404, url
    assert client.patch("/api/v1/projects/gl/team-ab/other", json={"target_level": 1}).status_code == 404
    # Cancelling is for admins: the same 403 for any id, so it reveals nothing about another team's runs.
    assert client.delete(f"/api/v1/runs/{theirs}").status_code == client.delete("/api/v1/runs/999999").status_code == 403
    item = {"target": "check", "target_id": "repo.gitignore", "decision": "excluded", "reason": "test de cloisonnement"}
    assert client.put("/api/v1/scope", json={"instance": "gl", "project": "team-ab/other", "items": [item]}).status_code == 404

    # The aggregates, seen from the sibling team: only its own project.
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "bob", namespaces=frozenset({("gl", "team-ab")}))
    rows = client.get("/api/v1/projects/export.csv?detail=true").text
    assert "team-ab/other" in rows and "team-a/app" not in rows
    assert [r["key"] for r in client.get("/api/v1/groups/heatmap?instance=gl").json()["rows"]] == ["team-ab"]
    assert [(g["key"], g["total"]) for g in client.get("/api/v1/groups/overview?instance=gl").json()] == [("team-ab", 1)]
    summary = client.get("/api/v1/projects/summary").json()
    assert summary["total"] == 1
    # Practices behind the score add up, and a project with open vulnerabilities counts as covered.
    row = client.get("/api/v1/projects").json()["items"][0]
    assert sum(row["practices"][k] for k in ("done", "partial", "missing", "unknown")) == row["practices"]["counted"] > 0
    assert summary["practices"]["missing"] == row["practices"]["missing"]
    assert row["vuln_coverage"] == "reporting" and summary["vuln_coverage"] == {"reporting": 1, "clean": 0, "blind": 0, "unmeasured": 0}
    assert client.get("/api/v1/projects?vuln_coverage=blind").json()["items"] == []
    # A fully compliant project has its level-1 foundation; no history older than 30 days, so no trend yet.
    assert (summary["foundation_ok"], summary["unmeasured"], summary["compared"], summary["improving"]) == (1, 0, 0, 0)
    assert client.get("/api/v1/projects?foundation_missing=true").json()["items"] == []
    assert client.get("/api/v1/projects?trend=down").json()["items"] == client.get("/api/v1/projects?unmeasured=true").json()["items"] == []
    # Open vulnerabilities add up over the viewer's scope only, and name only their projects.
    assert summary["vulns"]["total"] == 4 and summary["vulns"]["projects"] == 1
    assert [e["path"] for e in summary["vulns"]["exposed"]] == ["team-ab/other"]
    vulns = client.get("/api/v1/vulnerabilities").json()
    assert vulns["measured"] == 1 and [(v["key"], v["severity"], v["projects"]) for v in vulns["items"]] == [("CVE-2021-44228", "critical", 1), ("Weak hash", "low", 1)]
    assert [v["key"] for v in client.get("/api/v1/vulnerabilities?q=log4").json()["items"]] == ["CVE-2021-44228"]
    # One project's own list: its findings only, and nothing of a project outside the viewer's scope.
    assert client.get("/api/v1/vulnerabilities?instance=gl&project=team-ab/other").json()["items"] == vulns["items"]
    assert {k: v for k, v in client.get("/api/v1/vulnerabilities?instance=gl&project=team-a/app").json().items() if k != "sla_hours"} == {"measured": 0, "items": []}
    # Log4Shell, open since 2021, critical in a project without environment (counted as prod): Hors cycle, 30 days, long past.
    # The low one is Planifié (90 days) and detected later: on time.
    assert [(v["key"], v["response"], v["overdue"]) for v in vulns["items"]] == [("CVE-2021-44228", "out_of_cycle", 1), ("Weak hash", "scheduled", 0)]
    assert summary["vulns"]["overdue"] == {"immediate": 0, "out_of_cycle": 1, "scheduled": 0} and summary["vulns"]["dated"] == 2
    assert client.get("/api/v1/vulnerabilities/projects?key=CVE-2021-44228").json()[0]["overdue"] is True
    by_project = client.get("/api/v1/vulnerabilities/by-project").json()
    assert by_project["next_offset"] is None and [(r["path"], r["total"], r["overdue"], r["by_response"]) for r in by_project["items"]] == [
        ("team-ab/other", 2, 1, {"immediate": 0, "out_of_cycle": 1, "scheduled": 1, "deferred": 0})]
    assert client.get("/api/v1/vulnerabilities/by-project?q=nope").json()["items"] == []
    assert [(b["branch"], b["last_status"]) for b in client.get("/api/v1/projects/gl/team-ab/other/branch-scores").json()] == [("main", "succeeded")]
    assert client.get("/api/v1/projects/gl/team-a/app/branch-scores").status_code == 404
    assert [r["path"] for r in client.get("/api/v1/vulnerabilities/projects?key=CVE-2021-44228").json()] == ["team-ab/other"]
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    assert client.get("/api/v1/projects/summary").json()["vulns"]["critical"] == 2
    assert [r["path"] for r in client.get("/api/v1/vulnerabilities/projects?key=CVE-2021-44228").json()] == ["team-a/app", "team-ab/other"]
    own = client.get("/api/v1/vulnerabilities?instance=gl&project=team-a/app").json()
    assert own["measured"] == 1 and own["items"] and all(v["projects"] == 1 for v in own["items"])
    page = client.get("/api/v1/vulnerabilities/by-project?limit=1").json()
    assert len(page["items"]) == 1 and page["next_offset"] == 1
    assert len(client.get("/api/v1/vulnerabilities/by-project?offset=1&limit=1").json()["items"]) == 1
    assert {k: v for k, v in client.get("/api/v1/vulnerabilities?instance=gl&namespace=teamxa").json().items() if k != "sla_hours"} == {"measured": 0, "items": []}
    assert client.get("/api/v1/projects/summary?instance=gl&namespace=teamxa").json()["vulns"] is None  # never measured: unknown, not 0
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "bob", namespaces=frozenset({("gl", "team-ab")}))

    # A project no longer tracked stays out of reach, its analyses included.
    async def disable():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        await pool.execute("UPDATE projects SET enabled = false WHERE gitlab_id = 7")
        await pool.close()
    asyncio.run(disable())
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}))
    assert client.get(f"/api/v1/runs/{mine}").status_code == 404
    assert client.get("/api/v1/vulnerabilities?instance=gl&project=team-a/app").json()["items"] == []
    # Its page stays open to an admin (project_row), its vulnerability list too; a path alone may name two projects.
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    assert client.get("/api/v1/vulnerabilities?instance=gl&project=team-a/app").json()["items"] == own["items"]
    assert client.get("/api/v1/vulnerabilities?project=team-a/app").status_code == 422


def test_small_leaks_closed(client, db):
    import asyncio
    assert client.get("/api/v1/health").json() == {"status": "ok"}
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}))
    assert client.get("/api/v1/scope?instance=gl").status_code == 200
    assert client.get("/api/v1/scope?instance=elsewhere").status_code == 404

    async def drift():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        pid = await pool.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
        await pool.execute("INSERT INTO project_state (project_id, score, statuses) VALUES ($1, 40, $2)"
                           " ON CONFLICT (project_id) DO UPDATE SET statuses = $2",
                           pid, {"Version control": {"status": "implemented"}, "Pratique retirée du référentiel": {"status": "partial"}})
        await pool.close()
    asyncio.run(drift())
    for detail in ("false", "true"):
        text = client.get(f"/api/v1/projects/export.csv?detail={detail}").text
        assert "team-a/app" in text and "retirée" not in text


def test_empty_webhook_secret_accepts_nothing(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from periskope_scheduler import app as scheduler

    (tmp_path / "gitlab-webhook-gl").mkdir()
    (tmp_path / "gitlab-webhook-gl" / "token").write_text("")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    scheduler.state["instances"] = {"gl": INSTANCE}
    hook = TestClient(scheduler.app)  # no lifespan: the check happens before any database or queue access
    assert hook.post("/hooks/gitlab/gl", json={"object_kind": "push"}).status_code == 401
    assert hook.post("/hooks/gitlab/gl", json={"object_kind": "push"}, headers={"X-Gitlab-Token": ""}).status_code == 401


async def test_first_push_brings_an_empty_project_in(db, tmp_path, monkeypatch):
    """A project created empty is set aside; its first commit queues a sync instead of waiting for the night."""
    import httpx
    from arq import create_pool
    from arq.connections import RedisSettings
    from periskope_scheduler import app as scheduler

    (tmp_path / "gitlab-webhook-gl").mkdir()
    (tmp_path / "gitlab-webhook-gl" / "token").write_text("s3cret")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    await db.execute("INSERT INTO projects (instance, gitlab_id, path, namespace_path, namespace_kind, default_branch, excluded_reason, enabled)"
                     " VALUES ('gl', 9960, 'team-a/new', 'team-a', 'group', NULL, 'projet vide', false),"
                     " ('gl', 9961, 'team-a/old', 'team-a', 'group', 'main', 'projet archivé', false)")
    arq = await create_pool(RedisSettings.from_dsn(os.environ.get("PERISKOPE_TEST_VALKEY_URL", "redis://localhost:56379")))
    monkeypatch.setitem(scheduler.state, "instances", {"gl": INSTANCE})
    monkeypatch.setitem(scheduler.state, "arq", arq)
    monkeypatch.setitem(scheduler.state, "db", db)
    hook = httpx.AsyncClient(transport=httpx.ASGITransport(app=scheduler.app), base_url="http://s", headers={"X-Gitlab-Token": "s3cret"})

    def push(gitlab_id):
        return {"object_kind": "push", "ref": "refs/heads/main", "project": {"id": gitlab_id, "default_branch": "main"}}
    try:
        assert (await hook.post("/hooks/gitlab/gl", json=push(9961))).json() == {"queued": None}  # archived: nothing to do
        assert (await hook.post("/hooks/gitlab/gl", json=push(9960))).json() == {"queued": "sync"}
    finally:
        await arq.delete("arq:job:sync:gl")
        await arq.zrem("collect:gl", "sync:gl")
        await hook.aclose()
        await arq.aclose()


def test_member_events_drop_cached_rights(tmp_path, monkeypatch):
    """A right given or taken in GitLab reaches Periskope on the person's next call, not 15 min later."""
    import asyncio

    import httpx
    from arq import create_pool
    from arq.connections import RedisSettings
    from periskope_collector import worker
    from periskope_scheduler import app as scheduler

    (tmp_path / "gitlab-webhook-gl").mkdir()
    (tmp_path / "gitlab-webhook-gl" / "token").write_text("s3cret")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    alice, bob = f"s-{uuid.uuid4().hex}", f"s-{uuid.uuid4().hex}"

    async def found(*_a, **_k):
        return {"username": "Alice", "groups": ["team-a"], "projects": [], "maintains": []}
    monkeypatch.setattr(worker, "memberships", found)

    async def scenario():
        arq = await create_pool(RedisSettings.from_dsn(os.environ.get("PERISKOPE_TEST_VALKEY_URL", "redis://localhost:56379")))
        monkeypatch.setitem(scheduler.state, "instances", {"gl": INSTANCE})
        monkeypatch.setitem(scheduler.state, "arq", arq)
        hook = httpx.AsyncClient(transport=httpx.ASGITransport(app=scheduler.app), base_url="http://s", headers={"X-Gitlab-Token": "s3cret"})
        try:
            # The collector's read of alice's rights also notes her GitLab account.
            await worker.resolve_memberships({"redis": arq, "gl": None, "instance": INSTANCE}, alice, "alice", None)
            await arq.set(f"members:{bob}:gl", "{}", ex=900)
            assert await arq.smembers("members-of:gl:alice") == {alice.encode()}
            # Bob is added to a project: alice's rights stay cached.
            r = await hook.post("/hooks/gitlab/gl", json={"event_name": "user_add_to_team", "user_username": "bob"})
            assert r.json() == {"forgot": 0} and await arq.exists(f"members:{alice}:gl")
            r = await hook.post("/hooks/gitlab/gl", json={"event_name": "user_remove_from_group", "user_username": "ALICE"})
            assert r.json() == {"forgot": 1}
            assert not await arq.exists(f"members:{alice}:gl", "members-of:gl:alice") and await arq.exists(f"members:{bob}:gl")
            # A renamed group: nobody keeps rights read under the old path.
            r = await hook.post("/hooks/gitlab/gl", json={"event_name": "group_rename", "full_path": "team-b"})
            assert r.json() == {"queued": "sync"} and not await arq.exists(f"members:{bob}:gl")
        finally:
            await arq.delete(f"members:{alice}:gl", f"members:{bob}:gl", "members-of:gl:alice", "arq:job:sync:gl")
            await arq.zrem("collect:gl", "sync:gl")
            await hook.aclose()
            await arq.aclose()

    asyncio.run(scenario())


def test_exploitation_feeds_set_response_and_deadline(client, database_url, monkeypatch):
    """KEV and EPSS read from the mirror decide the SSVC response, hence the deadline: exploited is Immédiat, an unlikely critical is not."""
    import asyncio
    import gzip
    import json as js
    from datetime import UTC, datetime, timedelta

    import httpx
    import respx
    from periskope_db import vulns
    from periskope_scheduler import feeds

    # A daily archive: today's file is not there yet, yesterday's is.
    monkeypatch.setenv("PERISKOPE_KEV_URL", "https://nexus.internal/feeds/kev-{date}.json")
    today = datetime.now(UTC).date()
    kev_today, kev_yesterday = (f"https://nexus.internal/feeds/kev-{d.isoformat()}.json" for d in (today, today - timedelta(days=1)))
    monkeypatch.setenv("PERISKOPE_EPSS_URL", "https://mirror.internal/epss.csv.gz")
    kev = {"catalogVersion": "2026.11.08", "vulnerabilities": [{"cveID": "CVE-2023-0001", "dateAdded": "2026-01-02", "dueDate": "2026-01-23",
                                                                 "knownRansomwareCampaignUse": "Known"}]}
    epss = gzip.compress(b"#model_version:v2025.03.14,score_date:2026-11-08T00:00:00+0000\ncve,epss,percentile\n"
                         b"CVE-2023-0001,0.9,0.99\nCVE-2023-0002,0.001,0.1\nCVE-2023-0003,0.4,0.97\n")
    findings = [  # one project, two CVEs detected long ago and one two days ago (still within its deadline)
        {"key": "CVE-2023-0001", "cve": True, "severity": "medium", "title": "a", "type": "dependency_scanning", "detected_at": "2026-01-01T00:00:00Z"},
        {"key": "CVE-2023-0002", "cve": True, "severity": "critical", "title": "b", "type": "dependency_scanning", "detected_at": f"{today - timedelta(days=2)}T00:00:00Z"},
        {"key": "CVE-2023-0003", "cve": True, "severity": "low", "title": "c", "type": "dependency_scanning", "detected_at": "2026-01-01T00:00:00Z"},
    ]

    async def scenario():
        pool = await connect(database_url)
        pid = await pool.fetchval("INSERT INTO projects (instance, gitlab_id, path, namespace_path, namespace_kind, default_branch)"
                                  " VALUES ('gl', 9950, 'feeds/app', 'feeds', 'group', 'main') RETURNING id")
        await pool.execute("INSERT INTO project_state (project_id, vulns, vuln_findings) VALUES ($1, $2, $3)",
                           pid, {"critical": 1, "high": 0, "medium": 1, "low": 1, "info": 0, "unknown": 0}, findings)
        with respx.mock:
            respx.get(kev_today).mock(return_value=httpx.Response(404))
            respx.get(kev_yesterday).mock(return_value=httpx.Response(200, content=js.dumps(kev).encode()))
            respx.get("https://mirror.internal/epss.csv.gz").mock(return_value=httpx.Response(200, content=epss))
            await feeds.refresh(pool)
            # A broken feed the next night keeps yesterday's table and says why.
            respx.get(kev_today).mock(return_value=httpx.Response(200, content=b"<html>proxy</html>"))
            await feeds.refresh(pool)
        await vulns.ledger(pool)
        await pool.close()

    asyncio.run(scenario())
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "root", admin=True)
    items = {v["key"]: v for v in client.get("/api/v1/vulnerabilities?instance=gl&namespace=feeds").json()["items"]}
    assert items["CVE-2023-0001"]["kev"] is True and "priority" not in items["CVE-2023-0001"]          # exploited; no P1–P4 any more
    assert items["CVE-2023-0002"]["overdue"] == 0                                                       # critical but EPSS 0.1 %
    assert items["CVE-2023-0003"]["epss"] == pytest.approx(0.4)                                          # low, EPSS 40 %
    assert list(items) == ["CVE-2023-0001", "CVE-2023-0002", "CVE-2023-0003"]  # by response, then severity
    summary = client.get("/api/v1/projects/summary?instance=gl&namespace=feeds").json()
    assert summary["vulns"]["kev"] == 1 and summary["vulns"]["by_response"] == {"immediate": 1, "out_of_cycle": 2, "scheduled": 0, "deferred": 0}
    # SSVC in a project counted as prod: exploited → Immédiat (7 days, long past); critical unlikely → Hors cycle (30 days, 8 days old);
    # low but EPSS 40 % → Hors cycle, open since January.
    assert [items[k]["response"] for k in items] == ["immediate", "out_of_cycle", "out_of_cycle"]
    assert summary["vulns"]["overdue"] == {"immediate": 1, "out_of_cycle": 1, "scheduled": 0}
    assert summary["feeds"]["kev"]["rows"] == 1 and summary["feeds"]["kev"]["error"] == "JSONDecodeError"
    assert "nexus.internal" not in str(summary["feeds"])  # the internal address is never shown to users
    # The dashboard's counts open the list they count.
    listed = lambda q: [v["key"] for v in client.get(f"/api/v1/vulnerabilities?instance=gl&namespace=feeds&{q}").json()["items"]]
    assert listed("kev=true") == listed("response=immediate") == ["CVE-2023-0001"]
    assert listed("late=true") == ["CVE-2023-0001", "CVE-2023-0003"] and listed("late=true&response=out_of_cycle") == ["CVE-2023-0003"]
    assert summary["feeds"]["epss"]["rows"] == 3 and summary["feeds"]["epss"]["published"].startswith("2026-11-08")


def test_followed_means_measured(database_url):
    """followed (Context.tracking): a report read, with or without findings; a project never read is not followed."""
    import asyncio

    from periskope_collector.analysis import tracking

    async def scenario():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        followed = {}
        # The pool's codec takes jsonb as Python values: NULL (never read), [] (read, clean), a list (read, findings).
        for gid, findings in ((9911, None), (9912, []), (9913, [{"type": "sast", "severity": "high"}])):
            pid = await pool.fetchval("INSERT INTO projects (instance, gitlab_id, path, namespace_path, namespace_kind, default_branch)"
                                      " VALUES ('gl', $1, $2, 'team-f', 'group', 'main') RETURNING id", gid, f"team-f/p{gid}")
            await pool.execute("INSERT INTO project_state (project_id, vuln_findings) VALUES ($1, $2::jsonb)", pid, findings)
            followed[gid] = (await tracking(pool, "gl", pid))["followed"]
        await pool.close()
        return followed

    assert list(asyncio.run(scenario()).values()) == [False, True, True]


def test_failed_nightly_runs_are_retried_then_alerted_once(database_url, tmp_path, monkeypatch):
    """Tonight's failures are queued again an hour after they failed; three failed attempts make one alert, no more retries."""
    import asyncio

    import httpx
    import respx
    from periskope_scheduler import app as scheduler

    (tmp_path / "periskope-alerts").mkdir()
    (tmp_path / "periskope-alerts" / "url").write_text("https://chat.example.org/hooks/night\n")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))

    class Arq:
        def __init__(self):
            self.seen, self.jobs = set(), []

        async def set(self, key, value, nx=False, ex=None):
            if nx and key in self.seen:
                return None
            self.seen.add(key)
            return True

        async def delete(self, key):
            self.seen.discard(key)

        async def enqueue_job(self, name, *args, _queue_name=None, _job_id=None):
            self.jobs.append((name, args, _job_id))

    # Per project: (trigger, status, finished minutes ago) in order, the last one newest.
    plan = {
        "night/once": [("nightly", "failed", 120)],                        # failed 2 h ago: retried
        "night/just-now": [("nightly", "failed", 10)],                     # failed 10 min ago: not yet
        "night/thrice": [("nightly", "failed", 200), ("nightly", "failed", 130), ("nightly", "failed", 70)],  # given up: alerted
        "night/manual": [("user", "failed", 120)],                         # a manual run is never retried
        "night/recovered": [("nightly", "failed", 120), ("user", "succeeded", 60)],  # succeeded since
    }

    async def scenario():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        ids = {}
        for n, (path, attempts) in enumerate(plan.items()):
            pid = await pool.fetchval("INSERT INTO projects (instance, gitlab_id, path, namespace_path, namespace_kind, default_branch)"
                                      " VALUES ('gl', $1, $2, 'night', 'group', 'main') RETURNING id", 99500 + n, path)
            ids[path] = pid
            for k, (trigger, status, ago) in enumerate(attempts):
                # Created a few seconds apart, after local midnight; finished `ago` minutes back for the hour's delay.
                await pool.execute("INSERT INTO runs (project_id, branch, trigger, status, created_at, finished_at, referential_version)"
                                   " VALUES ($1, 'main', $2, $3, now() - make_interval(secs => $4), now() - make_interval(mins => $5), '5.0.2')",
                                   pid, trigger, status, 10 - k, ago)
        arq = Arq()
        scheduler.state.update(db=pool, arq=arq)
        await scheduler.retry_nightly()
        with respx.mock:
            route = respx.post("https://chat.example.org/hooks/night").mock(return_value=httpx.Response(200))
            await scheduler.alerts()
            await scheduler.alerts()
        await pool.close()
        return ids, arq.jobs, route

    ids, jobs, route = asyncio.run(scenario())
    # The session database is shared: only this test's projects are judged (see test_score_drop_alert_is_posted_once).
    ours = set(ids.values())
    assert [(name, args[0], args[1]) for name, args, _ in jobs if args[0] in ours] == [("analyse_project", ids["night/once"], "nightly")]
    night = [p for p in (json.loads(c.request.content)["props"] for c in route.calls) if p["kind"] == "nightly_failed"]
    assert len(night) == 1 and [x for x in night[0]["projects"] if x.startswith("night/")] == ["night/thrice"]



def test_refused_token_is_stored_and_alerted_once(database_url, tmp_path, monkeypatch):
    """The collector stores what GitLab answers for its token; a refusal is alerted once, again only after an accepted check."""
    import asyncio

    import httpx
    import respx
    from periskope_clients.gitlab import GitLab
    from periskope_collector.worker import check_tokens
    from periskope_scheduler import app as scheduler

    (tmp_path / "periskope-alerts").mkdir()
    (tmp_path / "periskope-alerts" / "url").write_text("https://chat.example.org/hooks/tok\n")
    (tmp_path / "token").write_text("glpat-x\n")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    answers = []

    class Keys:
        async def set(self, *a, **k):
            return True

    async def scenario():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        gl = GitLab("https://gitlab.test", tmp_path / "token", transport=httpx.MockTransport(lambda request: httpx.Response(answers[-1])))
        ctx = {"instance": INSTANCE, "gl": gl, "sonar": None, "db": pool}
        scheduler.state.update(db=pool, arq=Keys())
        states, posted = [], []
        with respx.mock:
            route = respx.post("https://chat.example.org/hooks/tok").mock(return_value=httpx.Response(200))
            # refused twice (one alert), accepted (cleared), refused again (a new alert); a GitLab error is not a refusal.
            for status in (401, 401, 200, 403, 502):
                answers.append(status)
                await check_tokens(ctx)
                states.append(await pool.fetchval("SELECT token_state FROM gitlab_instances WHERE slug = 'gl'"))
                await scheduler.alerts()
                posted.append(sum(json.loads(c.request.content)["props"]["kind"] == "token_refused" for c in route.calls))
        await gl.aclose()
        await pool.close()
        return states, posted

    states, posted = asyncio.run(scenario())
    assert states == ["refused", "refused", "ok", "refused", "unknown"]
    assert posted == [1, 1, 1, 2, 2]


def test_only_an_admin_points_a_project_at_a_sonarqube_key(client):
    # The key is read with the service token: a maintainer naming another project's key would read that project's results.
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}), maintains=frozenset({("gl", "team-a")}))
    assert client.patch("/api/v1/projects/gl/team-a/app", json={"sonar_key": "secret_core"}).status_code == 403
    assert client.patch("/api/v1/projects/gl/team-a/app", json={"target_level": 2}).status_code == 200
