"""Are the scheduler's own keys accepted: Dependency-Track, Argo CD, and the Harbor and Nexus logins of periskope-registries.
One cheap read each, hourly and when an admin asks; the administration reads the answer from Valkey, never a key."""
from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import httpx
from periskope_core.settings import env, harbor_hosts, instances, nexus_of, secret

from periskope_scheduler import argocd, dtrack, oci, storage

# The answer, and an admin's request for a check now (taken by the next loop, within 20 s).
KEY, ASKED = "scheduler:tokens", "scheduler:tokens:asked"


def host(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0]


async def tried(call: Callable[[], Awaitable[httpx.Response]], accepted: Callable[[httpx.Response], bool] = lambda r: True) -> str:
    """ok, refused (401 or 403, or a 200 that says not signed in), or unknown when the source itself does not answer."""
    try:
        r = await call()
    except httpx.HTTPError:
        return "unknown"
    if r.status_code in (401, 403):
        return "refused"
    return ("ok" if accepted(r) else "refused") if r.status_code == 200 else "unknown"


async def check(transport: httpx.AsyncBaseTransport | None = None) -> list[dict[str, Any]]:
    """Each configured source with its state (ok, refused, unknown, or missing: no key mounted, or no login for that host) and the
    workspaces it serves: a Dependency-Track, Harbor or Nexus may serve several; Argo CD serves the tenant (no workspace)."""
    kw: dict[str, Any] = {"transport": transport} if transport else {}
    out: list[dict[str, Any]] = []
    every = instances().values()

    async def one(source: str, where: str, make: Callable[[], httpx.AsyncClient], path: str, accepted: Callable[[httpx.Response], bool] = lambda r: True,
                  workspaces: list[str] | None = None, **named: str) -> None:
        try:
            client = make()
        except OSError:
            state = "missing"
        else:
            async with client:
                state = await tried(lambda: client.get(path), accepted)
        out.append({"source": source, "host": where, "state": state, "workspaces": workspaces or [], **named})

    dts = dtrack.workspaces()
    for url, key in sorted(set(dts.values())):
        await one("dependency-track", host(url), lambda url=url, key=key: dtrack.client(url, key, **kw), "/v1/project?pageSize=1",
                  workspaces=sorted(s for s, dt in dts.items() if dt == (url, key)), secret=key)  # the Secret's name, never its key
    if argocd.configured():
        # Argo CD answers an unknown token on its session with 200 and loggedIn false.
        await one("argocd", host(env("ARGOCD_URL")), lambda: argocd.client(**kw), "/api/v1/session/userinfo", lambda r: bool(r.json().get("loggedIn")))
    try:
        logins = oci.credentials(secret("periskope-registries") / ".dockerconfigjson")
    except (OSError, ValueError, KeyError):
        logins = {}
    registries = [("harbor", h, f"https://{h}", "/api/v2.0/projects?page_size=1", sorted(i.slug for i in every if h in harbor_hosts(i)))
                  for h in sorted(storage.harbor_hosts())]
    registries += [("nexus", host(url), url, "/service/rest/v1/repositories", sorted(i.slug for i in every if nexus_of(i)[0] == url))
                   for url in sorted({url for url, _ in storage.nexus()})]
    for source, where, base, path, served in registries:
        # Without a login a registry answers anonymously: that proves nothing, so it is said missing, not ok.
        login = logins.get(where)

        def make(base: str = base, login: tuple[str, str] | None = login) -> httpx.AsyncClient:
            if login is None:
                raise FileNotFoundError
            from periskope_scheduler.feeds import trust
            return httpx.AsyncClient(base_url=base, auth=login, timeout=httpx.Timeout(30, connect=10), verify=trust(), **kw)
        await one(source, where, make, path, workspaces=served)
    return out


async def refresh(redis: Any) -> list[dict[str, Any]]:
    # Dated as a whole: with no source configured, the page still sees the check was made.
    found = await check()
    await redis.set(KEY, json.dumps({"checked_at": datetime.now(UTC).isoformat(), "sources": found}))
    return found
