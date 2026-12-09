"""Vulnerability-Lookup (CIRCL, self-hostable), read only after each DT synchronisation: the OSV record of each GitHub advisory a finding
names, for the fixed version of every package line it lists. A record read (or known absent) stays a week; one that failed is tried
again next hour."""
from __future__ import annotations

from urllib.parse import quote

import asyncpg
import httpx
import structlog
from periskope_core.settings import env

from periskope_scheduler.feeds import trust

log = structlog.get_logger()
PER_RUN = 500
KEEP_DAYS = 7


def configured() -> bool:
    return bool(env("LOOKUP_URL", ""))


def affected(record: dict) -> list[dict]:
    """The part of an OSV record the fix needs: package, ranges and listed versions."""
    return [{k: a[k] for k in ("package", "ranges", "versions") if k in a} for a in record.get("affected") or [] if isinstance(a, dict)]


async def refresh(db: asyncpg.Pool, client: httpx.AsyncClient | None = None) -> dict[str, int]:
    ids = [r["id"] for r in await db.fetch(
        "SELECT DISTINCT unnest(ghsa) AS id FROM dt_findings EXCEPT"
        f" SELECT id FROM vuln_osv WHERE error IS NULL AND fetched_at > now() - interval '{KEEP_DAYS} days' ORDER BY 1 LIMIT {PER_RUN}")]
    own = client is None
    client = client or httpx.AsyncClient(base_url=env("LOOKUP_URL").rstrip("/"), timeout=httpx.Timeout(30, connect=10),
                                         proxy=env("FEEDS_PROXY", "") or None, verify=trust(), follow_redirects=True)
    read = failed = 0
    try:
        for i in ids:
            try:
                resp = await client.get(f"/api/vulnerability/{quote(i)}")
                # Unknown there: an answer too, asked again with the others next week.
                if resp.status_code != 404:
                    resp.raise_for_status()
                rows, error = (affected(resp.json() or {}) if resp.status_code != 404 else []), None
                read += 1
            except (httpx.HTTPError, ValueError) as e:
                # The reason, never the address.
                rows, error = None, f"HTTP {e.response.status_code}" if isinstance(e, httpx.HTTPStatusError) else type(e).__name__
                failed += 1
            await db.execute("INSERT INTO vuln_osv (id, affected, error) VALUES ($1, $2, $3) ON CONFLICT (id) DO UPDATE SET"
                             " affected = coalesce(excluded.affected, vuln_osv.affected), error = excluded.error, fetched_at = now()", i, rows, error)
    finally:
        if own:
            await client.aclose()
    log.info("lookup_refreshed", read=read, failed=failed)
    return {"read": read, "failed": failed}
