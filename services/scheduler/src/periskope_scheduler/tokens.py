"""Are the scheduler's own keys accepted: each workspace's Dependency-Track. One cheap read each, hourly and when an admin asks; the
administration reads the answer from Valkey, never a key."""
from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import httpx

from periskope_scheduler import dtrack

# The answer, and an admin's request for a check now (taken by the next loop, within 20 s).
KEY, ASKED = "scheduler:tokens", "scheduler:tokens:asked"


async def tried(client: httpx.AsyncClient, path: str) -> str:
    """ok, refused (401 or 403), or unknown when the source itself does not answer."""
    try:
        r = await client.get(path)
    except httpx.HTTPError:
        return "unknown"
    return "refused" if r.status_code in (401, 403) else "ok" if r.status_code == 200 else "unknown"


async def check(transport: httpx.AsyncBaseTransport | None = None) -> list[dict[str, Any]]:
    """Each Dependency-Track with its state (ok, refused, unknown, or missing: no key mounted) and the workspaces it serves: it may
    serve several."""
    kw: dict[str, Any] = {"transport": transport} if transport else {}
    out: list[dict[str, Any]] = []
    dts = dtrack.workspaces()
    for url, key in sorted(set(dts.values())):
        try:
            client = dtrack.client(url, key, **kw)
        except OSError:
            state = "missing"
        else:
            async with client:
                state = await tried(client, "/v1/project?pageSize=1")
        out.append({"source": "dependency-track", "host": url.split("://", 1)[-1].split("/", 1)[0], "state": state,
                    "workspaces": sorted(s for s, dt in dts.items() if dt == (url, key)), "secret": key})  # the Secret's name, never its key
    return out


async def refresh(redis: Any) -> list[dict[str, Any]]:
    # Dated as a whole: with no source configured, the page still sees the check was made.
    found = await check()
    await redis.set(KEY, json.dumps({"checked_at": datetime.now(UTC).isoformat(), "sources": found}))
    return found
