"""« Corriger dans GitLab »: the person's own GitLab login, Maintainers only, a preview before anything changes, an audit line."""
import asyncio
import json
import os
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
import respx
from cryptography.fernet import Fernet
from periskope_db import Viewer, connect

sys.path.insert(0, str(Path(__file__).parent))  # importlib mode: the shared fixtures live in test_integration
from test_integration import client, db  # noqa: F401

GITLAB = "https://gitlab.test"


@pytest.fixture
def fixit(tmp_path, monkeypatch):
    registry = tmp_path / "instances.json"
    registry.write_text(json.dumps([{"slug": "gl", "name": "GitLab", "url": GITLAB, "tracked_namespaces": ["team-a"], "fixes": True, "enterprise": False}]))
    for name, values in {"gitlab-oauth-gl": {"client_id": "app-id", "client_secret": "app-secret"}, "periskope-fixit": {"key": Fernet.generate_key().decode()}}.items():
        (tmp_path / name).mkdir()
        for k, v in values.items():
            (tmp_path / name / k).write_text(v)
    monkeypatch.setenv("PERISKOPE_INSTANCES_FILE", str(registry))
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("PERISKOPE_PUBLIC_URL", "https://periskope.test")

    async def failing_run():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        pid = await pool.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
        run = await pool.fetchval(
            "INSERT INTO runs (project_id, branch, trigger, status, score, referential_version, results) VALUES ($1, 'main', 'nightly', 'succeeded', 50, '5.0.2', $2) RETURNING id",
            pid, {"gitlab.pipeline_must_succeed": {"status": "fail", "message": "merge possible avec un pipeline en échec"},
                  "gitlab.approvals_required": {"status": "fail", "message": "x"}, "repo.gitignore": {"status": "pass", "message": "ok"}})
        await pool.execute("INSERT INTO project_state (project_id, score, last_run_id) VALUES ($1, 50, $2) ON CONFLICT (project_id) DO UPDATE SET last_run_id = $2", pid, run)
        await pool.close()
    asyncio.run(failing_run())


def maintainer():
    return Viewer(f"s-{uuid.uuid4().hex}", "alice", namespaces=frozenset({("gl", "team-a")}), maintains=frozenset({("gl", "team-a")}))


def login(api, return_to):
    """The login answer: GitLab's authorize URL, and the binding cookie (Secure, so sent by hand over the test's http)."""
    resp = api.post("/api/v1/fixit/gl/login", json={"return_to": return_to})
    assert "httponly" in resp.headers["set-cookie"].lower() and "secure" in resp.headers["set-cookie"].lower()
    return resp.json()["url"], {"cookie": f"periskope_fixit={resp.cookies['periskope_fixit']}"}


def connect_gitlab(api):
    started, bound = login(api, "/p/gl/team-a/app?vue=preuves")
    q = parse_qs(urlparse(started).query)
    assert started.startswith(f"{GITLAB}/oauth/authorize") and q["client_id"] == ["app-id"] and q["code_challenge_method"] == ["S256"]
    with respx.mock(assert_all_called=False) as gl:
        token = gl.post(f"{GITLAB}/oauth/token").mock(return_value=httpx.Response(200, json={"access_token": "user-token", "expires_in": 7200}))
        back = api.get(f"/api/v1/fixit/gl/callback?state={q['state'][0]}&code=abc", headers=bound, follow_redirects=False)
    assert back.status_code == 302 and back.headers["location"] == "/p/gl/team-a/app?vue=preuves"
    sent = parse_qs(token.calls[0].request.content.decode())
    assert sent["code_verifier"][0] and sent["client_secret"] == ["app-secret"]
    # The single-use state cannot be replayed.
    assert api.get(f"/api/v1/fixit/gl/callback?state={q['state'][0]}&code=abc", headers=bound, follow_redirects=False).status_code == 400
    # A login link opened in another browser (no binding cookie) completes nothing, and burns the state.
    started, _ = login(api, "/")
    other = parse_qs(urlparse(started).query)["state"][0]
    assert api.get(f"/api/v1/fixit/gl/callback?state={other}&code=abc", follow_redirects=False).status_code == 400


def test_fix_flow(client, db, fixit):  # noqa: F811
    client.who["v"] = maintainer()
    listed = client.get("/api/v1/projects/gl/team-a/app/fixes").json()
    # CE: the Premium approval fix is not offered; passing checks are not either.
    assert listed["enabled"] and listed["can_fix"] and not listed["connected"]
    assert [i["check"] for i in listed["items"]] == ["gitlab.pipeline_must_succeed"]
    assert client.post("/api/v1/projects/gl/team-a/app/fixes/gitlab.pipeline_must_succeed/preview").status_code == 428

    connect_gitlab(client)
    assert client.get("/api/v1/fixit/gl/status").json() == {"connected": True}
    with respx.mock(assert_all_called=False) as gl:
        gl.get(f"{GITLAB}/api/v4/user").mock(return_value=httpx.Response(200, json={"username": "alice"}))
        gl.get(f"{GITLAB}/api/v4/projects/7").mock(return_value=httpx.Response(200, json={"only_allow_merge_if_pipeline_succeeds": False}))
        put = gl.put(f"{GITLAB}/api/v4/projects/7").mock(return_value=httpx.Response(200, json={}))
        preview = client.post("/api/v1/projects/gl/team-a/app/fixes/gitlab.pipeline_must_succeed/preview").json()
        assert preview["changes"] == [{"what": "Merge avec un pipeline en échec", "before": "possible", "after": "bloqué"}]
        assert not put.called  # a preview changes nothing
        done = client.post("/api/v1/projects/gl/team-a/app/fixes/gitlab.pipeline_must_succeed").json()
    assert put.called and put.calls[0].request.headers["authorization"] == "Bearer user-token"
    assert json.loads(put.calls[0].request.content) == {"only_allow_merge_if_pipeline_succeeds": True} and done["run"]

    async def audited():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        row = await pool.fetchrow("SELECT actor, after FROM audit_log WHERE action = 'fix.apply' ORDER BY at DESC LIMIT 1")
        await pool.close()
        return row
    row = asyncio.run(audited())
    assert row["actor"] == "alice" and row["after"]["check"] == "gitlab.pipeline_must_succeed"


def test_who_may_fix(client, db, fixit):  # noqa: F811
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "bob", namespaces=frozenset({("gl", "team-a")}))  # member, not Maintainer
    assert not client.get("/api/v1/projects/gl/team-a/app/fixes").json()["can_fix"]
    assert client.post("/api/v1/projects/gl/team-a/app/fixes/gitlab.pipeline_must_succeed").status_code == 403
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "eve", namespaces=frozenset({("gl", "team-ab")}), maintains=frozenset({("gl", "team-ab")}))
    assert client.post("/api/v1/projects/gl/team-a/app/fixes/gitlab.pipeline_must_succeed").status_code == 404
    client.who["v"] = maintainer()
    # Never an open redirect after the GitLab login.
    started, bound = login(client, "//evil.test/x")
    nonce = parse_qs(urlparse(started).query)["state"][0]
    with respx.mock:
        respx.post(f"{GITLAB}/oauth/token").mock(return_value=httpx.Response(200, json={"access_token": "t", "expires_in": 7200}))
        assert client.get(f"/api/v1/fixit/gl/callback?state={nonce}&code=x", headers=bound, follow_redirects=False).headers["location"] == "/"


def test_disabled_instance_offers_nothing(client, db, tmp_path, monkeypatch):  # noqa: F811
    registry = tmp_path / "instances.json"
    registry.write_text(json.dumps([{"slug": "gl", "name": "GitLab", "url": GITLAB, "tracked_namespaces": ["team-a"]}]))
    monkeypatch.setenv("PERISKOPE_INSTANCES_FILE", str(registry))
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    client.who["v"] = maintainer()
    assert client.get("/api/v1/projects/gl/team-a/app/fixes").json() == {"enabled": False, "can_fix": False, "connected": False, "items": []}
    assert client.post("/api/v1/fixit/gl/login", json={}).status_code == 404


def test_cve_issue(client, db, fixit):  # noqa: F811
    """A confidential issue to fix one CVE, opened with the person's own account, due at the deadline, with the update the screens show and
    its commands; that update removes the dependency's other CVEs, so it is their issue too. One per project and update."""
    async def seed():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        pid = await pool.fetchval("SELECT id FROM projects WHERE gitlab_id = 7")
        await pool.execute("DELETE FROM cve_issues; DELETE FROM vuln_ledger WHERE key = 'CVE-2021-44228'")
        await pool.execute("INSERT INTO dt_projects (uuid, name, version, project_id, instance) VALUES ('i-app', 'team-a/app', '1.2', $1, 'gl')"
                           " ON CONFLICT (uuid) DO UPDATE SET project_id = $1", pid)
        await pool.execute(
            "INSERT INTO dt_findings (project, component, vuln, key, cve, severity, title, component_name, component_version, purl, ghsa)"
            " VALUES ('i-app', 'c1', 'v1', 'CVE-2021-44228', true, 'critical', 'Log4Shell', 'org.apache.logging.log4j:log4j-core', '2.14.1',"
            " 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', ARRAY['GHSA-jfh8-c2jp-5v3q']),"
            " ('i-app', 'c1', 'v2', 'CVE-2021-45046', true, 'critical', 'Log4j', 'org.apache.logging.log4j:log4j-core', '2.14.1',"
            " 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', ARRAY['GHSA-7rjr-3q55-vv33']) ON CONFLICT DO NOTHING")
        # Log4Shell's own fix, 2.15.0, is hit by the next CVE: the issue asks for 2.16.0, once.
        for ghsa, fixed in (("GHSA-jfh8-c2jp-5v3q", "2.15.0"), ("GHSA-7rjr-3q55-vv33", "2.16.0")):
            await pool.execute("INSERT INTO vuln_osv (id, affected) VALUES ($2, $1) ON CONFLICT (id) DO UPDATE SET affected = $1",
                               [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                                 "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": fixed}]}]}], ghsa)
        await pool.execute("INSERT INTO vuln_ledger (project_id, key, opened_at, priority, response, deadline_at)"
                           " VALUES ($1, 'CVE-2021-44228', now() - interval '2 days', 'critical', 'immediate', '2027-01-15T12:00:00Z')", pid)
        await pool.close()
    asyncio.run(seed())
    url = "/api/v1/projects/gl/team-a/app/cve/CVE-2021-44228/issue"
    # Another team sees nothing, not even that the project exists.
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "eve", namespaces=frozenset({("gl", "team-ab")}))
    assert client.post(url).status_code == 404
    client.who["v"] = Viewer(f"s-{uuid.uuid4().hex}", "bob", namespaces=frozenset({("gl", "team-a")}))   # a Developer may open one
    assert client.post(url).status_code == 428
    connect_gitlab(client)
    with respx.mock(assert_all_called=False) as gl:
        made = gl.post(f"{GITLAB}/api/v4/projects/7/issues").mock(return_value=httpx.Response(201, json={"iid": 12, "web_url": f"{GITLAB}/team-a/app/-/issues/12"}))
        first = client.post(url).json()
        again = client.post(url).json()
        sibling = client.post(url.replace("44228", "45046")).json()
    sent = json.loads(made.calls[0].request.content)
    assert made.call_count == 1 and made.calls[0].request.headers["authorization"] == "Bearer user-token"
    assert sent["confidential"] and sent["due_date"] == "2027-01-15" and sent["title"] == "Mettre à jour log4j-core 2.14.1 → 2.16.0 : CVE-2021-44228 (et 1 autre CVE)"
    assert "**2.16.0**" in sent["description"] and "-DdepVersion=2.16.0" in sent["description"] and "CVE-2021-45046" in sent["description"] and "https://periskope.test/vulnerabilites/cve/CVE-2021-44228" in sent["description"]
    assert first == {"iid": 12, "url": f"{GITLAB}/team-a/app/-/issues/12", "existing": False} and again["existing"] and sibling == again
    sheet = client.get("/api/v1/dt/cve/CVE-2021-44228").json()
    assert sheet["issues"] == [{"instance": "gl", "path": "team-a/app", "iid": 12, "url": f"{GITLAB}/team-a/app/-/issues/12", "state": "opened", "assignees": [], "mrs": 0}] and sheet["issue_instances"] == ["gl"]
    # A third CVE only the next major version fixes: the issue of the first two is not its own, and its own asks for that version. Names
    # come from SBOMs: what one of them holds never becomes a GitLab command.
    async def third():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        await pool.execute("INSERT INTO dt_findings (project, component, vuln, key, cve, severity, title, component_name, component_version, purl, ghsa)"
                           " VALUES ('i-app', 'c1', 'v3', 'CVE-2099-0333', true, 'high', E'Titre\\n/close', 'org.apache.logging.log4j:log4j-core', '2.14.1',"
                           " 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', ARRAY['GHSA-3333-3333-3333']) ON CONFLICT DO NOTHING")
        await pool.execute("INSERT INTO vuln_osv (id, affected) VALUES ('GHSA-3333-3333-3333', $1) ON CONFLICT (id) DO UPDATE SET affected = $1",
                           [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.0"}]}]}])
        await pool.execute("UPDATE dt_projects SET name = E'team-a/app\\n/assign @chef' WHERE uuid = 'i-app'")
        await pool.close()
    asyncio.run(third())
    win = client.get("/api/v1/dt/quickwins?instance=gl&project=team-a/app").json()
    line = next(w for w in win if w["component"].endswith("log4j-core") and w["version"] == "2.14.1")
    assert (line["target"], line["beyond"], line["fixed"]) == ("2.16.0", "3.0.0", 2)
    with respx.mock(assert_all_called=False) as gl:
        own = gl.post(f"{GITLAB}/api/v4/projects/7/issues").mock(return_value=httpx.Response(201, json={"iid": 13, "web_url": f"{GITLAB}/team-a/app/-/issues/13"}))
        assert client.post(url.replace("CVE-2021-44228", "CVE-2099-0333")).json()["iid"] == 13
    asked = json.loads(own.calls[0].request.content)
    assert asked["title"].startswith("Mettre à jour log4j-core 2.14.1 → 3.0.0 : CVE-2099-0333") and "version majeure" in asked["description"]
    assert not [x for x in asked["description"].splitlines() if x.startswith("/")]
    # On a CVE's sheet, the version that removes it, with its own deadline (none here), not that of its neighbours.
    sheet = client.get("/api/v1/dt/quickwins?key=CVE-2099-0333").json()[0]
    assert (sheet["target"], sheet["deadline_at"], line["deadline_at"][:10]) == ("3.0.0", None, "2027-01-15")
    # The list of updates says who is on it.
    win = client.get("/api/v1/dt/quickwins?key=CVE-2021-45046").json()[0]
    held = win["projects"][0]
    assert (win["target"], held["issue"], held["can_issue"]) == ("2.16.0", {"iid": 12, "url": f"{GITLAB}/team-a/app/-/issues/12", "state": "opened", "assignees": [], "mrs": 0}, True)

    # Two people click at the same moment: the second is asked to wait, and GitLab gets one issue.
    async def forget():
        pool = await connect(os.environ["PERISKOPE_DATABASE_URL"])
        await pool.execute("DELETE FROM cve_issues")
        await pool.close()
    asyncio.run(forget())

    async def slowly(_):
        await asyncio.sleep(0.5)
        return httpx.Response(201, json={"iid": 14, "web_url": "https://gitlab.test/i/14"})
    with respx.mock(assert_all_called=False) as gl, ThreadPoolExecutor(2) as two:
        one = gl.post(f"{GITLAB}/api/v4/projects/7/issues").mock(side_effect=slowly)
        assert sorted(r.status_code for r in two.map(lambda _: client.post(url), range(2))) == [200, 409] and one.call_count == 1
        assert client.post(url).json() == {"iid": 14, "url": "https://gitlab.test/i/14", "existing": True}
