"""Scale check of the API on 10 instances × 1 000 projects. Slow: runs only with PERISKOPE_PERF=1."""
import os
import random
import statistics
import time
from datetime import UTC, datetime, timedelta

import pytest
from periskope_core.referential import ACTIVITIES
from periskope_core.settings import Instance
from periskope_db import Viewer, connect, vulns
from periskope_db.bootstrap import bootstrap
from periskope_db.dt import rebuild
from periskope_db.vulns import RESPONSES

pytestmark = pytest.mark.skipif(os.environ.get("PERISKOPE_PERF") != "1", reason="scale test: set PERISKOPE_PERF=1")
INSTANCES = {f"gl{i}": Instance(slug=f"gl{i}", name=f"GitLab {i}", url=f"https://gl{i}.test", tracked_namespaces=["g"]) for i in range(10)}
GROUPS = ["apps", "apps/web", "apps/web/front", "apps/mobile", "data", "data/etl", "infra", "infra/ci", "secu", "secu/tools"]
DIMS = sorted({a.dimension for a in ACTIVITIES.values()})
STATUSES = ["implemented", "partial", "not_implemented", "unknown"]


@pytest.fixture(scope="module")
def seeded(database_url):
    import asyncio

    async def seed():
        rnd = random.Random(1)
        pool = await connect(database_url)
        await bootstrap(pool, INSTANCES)
        projects = [(slug, n + 1, f"{GROUPS[n % 10]}/p{n}", GROUPS[n % 10], "group", "main") for slug in INSTANCES for n in range(1000)]
        await pool.copy_records_to_table("projects", records=projects, columns=["instance", "gitlab_id", "path", "namespace_path", "namespace_kind", "default_branch"])
        ids = [r["id"] for r in await pool.fetch("SELECT id FROM projects ORDER BY id")]
        runs, states, history = [], [], []
        for pid in ids:
            score = rnd.uniform(5, 98)
            runs += [(pid, "main", "nightly", "succeeded", score + 8, "5.0.2"), (pid, "main", "nightly", "succeeded", score, "5.0.2")]
            statuses = {a: {"status": rnd.choice(STATUSES)} for a in ACTIVITIES}
            states.append((pid, score, rnd.uniform(50, 95), {d: rnd.uniform(0, 100) for d in DIMS}, statuses))
            history += [(pid, f"2026-{m:02d}-01", score - (10 - m)) for m in range(1, 11)]
        await pool.copy_records_to_table("runs", records=runs, columns=["project_id", "branch", "trigger", "status", "score", "referential_version"])
        await pool.execute("UPDATE runs SET created_at = now() - interval '40 days', finished_at = now() - interval '40 days' WHERE id % 2 = 1")
        await pool.execute("UPDATE runs SET finished_at = now() WHERE id % 2 = 0")
        await pool.executemany("INSERT INTO project_state (project_id, score, coverage, by_dimension, statuses, last_run_id, last_success_at)"
                               " VALUES ($1, $2, $3, $4::jsonb, $5::jsonb, (SELECT max(id) FROM runs WHERE project_id = $1), now())"
                               " ON CONFLICT (project_id) DO UPDATE SET score = excluded.score, coverage = excluded.coverage, by_dimension = excluded.by_dimension,"
                               " statuses = excluded.statuses, last_run_id = excluded.last_run_id, last_success_at = excluded.last_success_at", states)
        await pool.execute("INSERT INTO history_monthly (project_id, month, score) SELECT * FROM unnest($1::bigint[], $2::date[], $3::real[])",
                           [h[0] for h in history], [__import__("datetime").date.fromisoformat(h[1]) for h in history], [h[2] for h in history])
        # Dependency-Track: one running brick per project, 20 CVEs each on 2 000 component versions, a few of them in thousands of projects.
        now = datetime.now(UTC)
        await pool.copy_records_to_table("dt_projects", records=[(f"b{pid}", f"brique-{pid}", "1.0", pid, now, "gl0") for pid in ids],
                                         columns=["uuid", "name", "version", "project_id", "bom_at", "instance"])
        findings, ledger = [], []
        for pid in ids:
            for c, k in {(int(2000 * rnd.random() ** 2), rnd.randrange(3)) for _ in range(20)}:
                key, late = f"CVE-2026-{c * 3 + k:05d}", rnd.randrange(-60, 90)
                findings.append((f"b{pid}", f"c{c}", key, key, True, ("critical", "high", "medium", "low")[k], f"org.example:lib-{c}", "1.0.0", f"pkg:maven/org.example/lib-{c}@1.0.0", [f"GHSA-{c}-{k}"], now - timedelta(days=30)))
                ledger.append((pid, key, now - timedelta(days=30), "high", rnd.choice(RESPONSES[:3]), now + timedelta(days=late)))
        await pool.copy_records_to_table("dt_findings", records=findings, columns=["project", "component", "vuln", "key", "cve", "severity", "component_name", "component_version", "purl", "ghsa", "attributed_at"])
        await pool.copy_records_to_table("vuln_ledger", records=ledger, columns=["project_id", "key", "opened_at", "priority", "response", "deadline_at"])
        # A year of follow-up: as many CVEs closed as open, an issue on one in ten, and four hundred components a brick among fifty thousand.
        await pool.execute("INSERT INTO vuln_ledger (project_id, key, opened_at, closed_at, priority, response, deadline_at, seen_at) SELECT project_id, 'CVE-2025-' || right(key, 5),"
                           " now() - make_interval(days => 40 + (random() * 300)::int), now() - make_interval(days => (random() * 39)::int), priority, response, now() - make_interval(days => (random() * 60)::int),"
                           " now() - interval '1 year' FROM vuln_ledger")
        await pool.execute("INSERT INTO cve_issues (project_id, key, iid, url, created_by, state, assignees) SELECT project_id, key, 1, 'u', 'x', 'opened', CASE WHEN random() < 0.5 THEN '{carol}'::text[] ELSE '{}' END"
                           " FROM vuln_ledger WHERE closed_at IS NULL AND random() < 0.1")
        await pool.execute("INSERT INTO dt_components (ref, name, version) SELECT 'pkg:maven/org.example/lib-' || n % 5000 || '@1.' || n / 5000, 'org.example:lib-' || n % 5000, '1.' || n / 5000 FROM generate_series(0, 49999) n")
        await pool.execute("INSERT INTO dt_parts (project, components) SELECT 'b' || p, (SELECT array_agg(DISTINCT 1 + (random() * random() * 49999)::int) FROM generate_series(1, 400) WHERE p IS NOT NULL) FROM unnest($1::bigint[]) p", ids)
        await pool.executemany("INSERT INTO vuln_osv (id, affected) VALUES ($1, $2)", [(f"GHSA-{c}-{k}", [{"package": {"ecosystem": "Maven", "name": f"org.example:lib-{c}"},
                               "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": f"1.0.{k + 1}"}]}]}]) for c in range(2000) for k in range(3)])
        await pool.execute("ANALYZE")
        # What the scheduler does with it: each project's open findings, then the ledger, every five minutes.
        async with pool.acquire() as conn:
            start = time.perf_counter()
            for slug in INSTANCES:
                await rebuild(conn, slug)
            merged = time.perf_counter()
        await pool.execute("ANALYZE")
        for turn in ("premier passage", "sans changement"):
            begun = time.perf_counter()
            await vulns.ledger(pool)
            print(f"\nregistre, {turn} : {time.perf_counter() - begun:.1f} s", end="")
        print(f"\nCVE par projet : {merged - start:.1f} s")
        await pool.close()
    asyncio.run(seed())


@pytest.fixture
def client(seeded, database_url, monkeypatch):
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


def timed(client, url, n=5):
    samples = []
    for _ in range(n):
        t = time.perf_counter()
        r = client.get(url)
        samples.append((time.perf_counter() - t) * 1000)
        assert r.status_code == 200, (url, r.text[:200])
    return statistics.median(samples)


def test_api_at_ten_thousand_projects(seeded, client):
    admin = Viewer("perf-admin", "admin", admin=True)
    member = Viewer("perf-member", "member", namespaces=frozenset((s, g) for s in INSTANCES for g in ("apps", "data")))
    report = {}
    for who, viewer in (("admin", admin), ("membre", member)):
        client.who["v"] = viewer
        for name, url in (("liste (50 lignes)", "/api/v1/projects?limit=50"), ("liste triée par score", "/api/v1/projects?limit=50&sort=score"),
                          ("résumé", "/api/v1/projects/summary"), ("résumé d'un groupe", "/api/v1/projects/summary?instance=gl3&namespace=apps"),
                          ("groupes", "/api/v1/groups"), ("carte de chaleur", "/api/v1/groups/heatmap"), ("tendance", "/api/v1/projects/trend"),
                          ("export CSV", "/api/v1/projects/export.csv"), ("mises à jour", "/api/v1/dt/quickwins"), ("mises à jour d'une CVE", "/api/v1/dt/quickwins?key=CVE-2026-00001"),
                          ("indicateurs", "/api/v1/indicators"), ("suivi", "/api/v1/tracking"), ("suivi d'un workspace", "/api/v1/tracking?instance=gl3"), ("à relancer", "/api/v1/tracking/urgent"),
                          ("registre", "/api/v1/tracking/register.csv?instance=gl3"), ("composant", "/api/v1/dt/components?q=lib-42"), ("CVE", "/api/v1/vulnerabilities"), ("par projet", "/api/v1/vulnerabilities/by-project"),
                          ("une version de composant", "/api/v1/dt/components?q=lib-4242+1.3")):
            report[f"{who} · {name}"] = round(timed(client, url, n=3 if "CSV" in name else 5))
    print("\n" + "\n".join(f"{k:45} {v:6} ms" for k, v in report.items()))
    # The spec's target: the portfolio page (50 rows, all instances) under 300 ms on the API side.
    assert report["admin · liste (50 lignes)"] < 300 and report["membre · liste (50 lignes)"] < 300

