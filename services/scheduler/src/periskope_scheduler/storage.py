"""Where the deliverables are kept, read only (hourly, after Argo CD): Harbor for images, Nexus for jars. Is a released version immutable
(Harbor immutable tag rule over every repository and tag; Nexus hosted repository that refuses a redeploy), and does the registry's
own log record the push of what runs (Harbor's project audit log)."""
from __future__ import annotations

import json
from urllib.parse import quote

import asyncpg
import httpx
import structlog
from periskope_core.settings import harbor_hosts as harbor_of
from periskope_core.settings import instances, nexus_of, secret

from periskope_scheduler import oci

log = structlog.get_logger()


def harbor_hosts() -> set[str]:
    """Every workspace's Harbor: an image that runs is read in the Harbor that holds it."""
    return {h for i in instances().values() for h in harbor_of(i)}


def nexus() -> list[tuple[str, list[str]]]:
    """Each Nexus of the workspaces, once, with its release repositories."""
    found: dict[str, list[str]] = {}
    for i in instances().values():
        url, names = nexus_of(i)
        if url:
            found[url] = sorted({*found.get(url, []), *names})
    return sorted(found.items())


def configured() -> bool:
    return bool(harbor_hosts() or nexus())


async def harbor(http: httpx.AsyncClient, project: str, repos: set[str]) -> tuple[bool, bool | None, str]:
    """(immutable, push of each deployed repository in the audit log, why)."""
    r = await http.get(f"/api/v2.0/projects/{quote(project, safe='')}/immutabletagrules")
    if r.status_code != 200:
        return False, None, f"règles d'immuabilité illisibles ({r.status_code})"
    every = lambda sels: any(s.get("pattern") == "**" and s.get("decoration") in (None, "matches", "repoMatches") for s in sels or [])
    rules = [x for x in r.json() or [] if not x.get("disabled")]
    immutable = any(every(x.get("tag_selectors")) and every((x.get("scope_selectors") or {}).get("repository")) for x in rules)
    found = []
    for repo in sorted(repos):
        name = repo.split("/", 1)[1] if "/" in repo else repo
        logs = await http.get(f"/api/v2.0/projects/{quote(project, safe='')}/logs", params={"q": f"operation=create,resource=~{name}", "page_size": 1})
        found.append(None if logs.status_code != 200 else bool(logs.json()))
    # Unreadable for one repository: unknown; read and missing for one: no.
    pushed = None if None in found else all(found)
    why = ("toutes les versions immuables (règle ** sur ** )" if immutable else "aucune règle d'immuabilité sur tous les dépôts et tous les tags") + (
        " ; push des images déployées au journal du projet" if pushed else " ; push d'une image déployée absent du journal" if pushed is False else " ; journal illisible")
    return immutable, pushed, why


async def nexus_repo(http: httpx.AsyncClient, name: str) -> tuple[bool, bool | None, str]:
    r = await http.get(f"/service/rest/v1/repositories/maven/hosted/{quote(name, safe='')}")
    if r.status_code != 200:
        return False, None, f"dépôt {name} illisible ({r.status_code})"
    policy = ((r.json() or {}).get("storage") or {}).get("writePolicy")
    # Nexus OSS has no audit-log API: the log stays unproven here.
    return policy == "ALLOW_ONCE", None, f"politique d'écriture {policy} (ALLOW_ONCE : une version publiée ne se remplace pas)"


async def sync(db: asyncpg.Pool, clients: dict[str, httpx.AsyncClient] | None = None) -> dict[str, int]:
    from periskope_scheduler.feeds import trust
    logins = oci.credentials(secret("periskope-registries") / ".dockerconfigjson")
    own = clients is None
    clients = {} if clients is None else clients

    def client(host: str, base: str) -> httpx.AsyncClient:
        if host not in clients and own:
            clients[host] = httpx.AsyncClient(base_url=base, auth=logins.get(host), timeout=httpx.Timeout(30, connect=10), verify=trust())
        return clients[host]

    rows = []
    try:
        # Harbor projects that hold an image running now, with the repositories that run.
        projects: dict[tuple[str, str], set[str]] = {}
        for images in await db.fetch("SELECT images FROM deployments WHERE current"):
            for i in json.loads(images["images"]) if isinstance(images["images"], str) else images["images"]:
                ref = oci.parse(i.get("ref") or "")
                if ref and ref.host in harbor_hosts():
                    projects.setdefault((ref.host, ref.repo.split("/", 1)[0]), set()).add(ref.repo)
        for (host, project), repos in sorted(projects.items()):
            rows.append(("harbor", host, project, *await harbor(client(host, f"https://{host}"), project, repos)))
        for url, names in nexus():
            host = url.split("://", 1)[-1].split("/", 1)[0]
            for name in names:
                rows.append(("nexus", host, name, *await nexus_repo(client(host, url), name)))
    finally:
        if own:
            for c in clients.values():
                await c.aclose()
    await db.executemany(
        "INSERT INTO registry_policies (kind, host, name, immutable, audit, detail) VALUES ($1, $2, $3, $4, $5, $6)"
        " ON CONFLICT (kind, host, name) DO UPDATE SET immutable = $4, audit = $5, detail = $6, checked_at = now()", rows)
    log.info("storage_synced", policies=len(rows))
    return {"policies": len(rows)}

