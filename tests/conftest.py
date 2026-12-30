"""A throwaway PostgreSQL database per test session (PERISKOPE_TEST_DATABASE_URL, default the local dev container)."""
import os
import subprocess
import sys
import uuid
from pathlib import Path

import asyncpg
import pytest

# The workspace registry the chart mounts; a test that needs other workspaces writes its own.
os.environ.setdefault("PERISKOPE_INSTANCES_FILE", str(Path(__file__).with_name("instances.json")))
ADMIN_URL = os.environ.get("PERISKOPE_TEST_DATABASE_URL", "postgresql://periskope:dev@localhost:55432/periskope")
ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "packages/checks/tests"))  # fake_gitlab, for a test file run alone


@pytest.fixture(scope="session")
def database_url():
    import asyncio
    name = f"test_{uuid.uuid4().hex[:8]}"

    async def admin(sql):
        try:
            conn = await asyncpg.connect(ADMIN_URL)
        except OSError:
            pytest.skip("no PostgreSQL for integration tests")
        await conn.execute(sql)
        await conn.close()

    asyncio.run(admin(f"CREATE DATABASE {name}"))
    url = ADMIN_URL.rsplit("/", 1)[0] + f"/{name}"
    subprocess.run(["alembic", "-c", str(ROOT / "packages/db/src/periskope_db/alembic.ini"), "upgrade", "head"],
                   env={**os.environ, "PERISKOPE_DATABASE_URL": url}, check=True, capture_output=True)
    yield url
    asyncio.run(admin(f"DROP DATABASE {name} WITH (FORCE)"))


@pytest.fixture(autouse=True)
def fake_gitlab_clock(monkeypatch):
    """The fake GitLab's data is dated: analyses judge it at its own NOW, not at today's date, or it ages out after 30 days."""
    from datetime import datetime

    from fake_gitlab import NOW
    from periskope_checks import context

    class Frozen(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW

    monkeypatch.setattr(context, "datetime", Frozen)
