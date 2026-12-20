"""Argo CD, read only (hourly, with Dependency-Track): each application's deployment journal (GitOps revision, images with their
digest, date, actor) tied to the GitLab project it deploys, and the cosign signature of every image digest that runs, verified by
Periskope itself (oci.py).

An application names its GitLab project with the annotation `periskope.io/project: group/project`; without it, an image whose
registry path is a project's path (GitLab's container registry) ties it, else the project its image says it was built from (label
`org.opencontainers.image.source`, for a Harbor whose paths are not GitLab's). `periskope.io/environment: test | prod` says where it
runs; without it, the destination namespace matched against argocd.environments (one cluster for every environment).
Its sync status, health and last operation are the installer's report."""
from __future__ import annotations

import fnmatch
import json
from collections.abc import Callable
from datetime import datetime
from typing import Any

import asyncpg
import httpx
import structlog
from periskope_core.settings import env, instances, secret

from periskope_scheduler import oci, storage

log = structlog.get_logger()
ANNOTATION = "periskope.io/project"
ENVIRONMENT = "periskope.io/environment"


def configured() -> bool:
    return bool(env("ARGOCD_URL", ""))


def client(**kw: Any) -> httpx.AsyncClient:
    from periskope_scheduler.feeds import trust
    token = (secret("periskope-argocd") / "token").read_text().strip()
    return httpx.AsyncClient(base_url=env("ARGOCD_URL").rstrip("/"), headers={"Authorization": f"Bearer {token}"},
                             timeout=httpx.Timeout(60, connect=10), verify=trust(), **kw)


def owner(app: dict[str, Any], paths: list[str]) -> str | None:
    """The GitLab path an application deploys: its annotation, else the longest project path one of its images lives under."""
    named = ((app.get("metadata") or {}).get("annotations") or {}).get(ANNOTATION)
    if named:
        return named.strip("/")
    best = None
    for image in (app.get("status") or {}).get("summary", {}).get("images") or []:
        if (ref := oci.parse(image)) is None:
            continue
        for p in paths:
            if (ref.repo == p or ref.repo.startswith(p + "/")) and (best is None or len(p) > len(best)):
                best = p
    return best


def project_path(source: str | None, gitlab: str) -> str | None:
    """group/project when the source is a project of this GitLab; None for another host (an upstream image names its own GitHub)."""
    if not source:
        return None
    url, base = httpx.URL(source), httpx.URL(gitlab)
    root = base.path.rstrip("/") + "/"
    return url.path.removeprefix(root).strip("/").removesuffix(".git") if url.host == base.host and url.path.startswith(root) else None


async def built_from(app: dict[str, Any], paths: dict[str, int], gitlab: str, registry: Callable[[str], oci.Registry | None]) -> str | None:
    """The GitLab project the application's images were built from. Images of several projects: none, the annotation has to say which."""
    refs = [oci.parse(i) for i in (app.get("status") or {}).get("summary", {}).get("images") or []]
    found = {project_path(await reg.source(r), gitlab) for r in refs if r and (reg := registry(r.host))} & paths.keys()
    return found.pop() if len(found) == 1 else None


def environment(app: dict[str, Any]) -> str | None:
    """test or prod: the annotation, else the first environment one of whose namespace patterns matches the destination."""
    named = ((app.get("metadata") or {}).get("annotations") or {}).get(ENVIRONMENT)
    namespace = ((app.get("spec") or {}).get("destination") or {}).get("namespace")
    if named or not namespace:
        return named
    patterns = json.loads(env("ARGOCD_ENVIRONMENTS", "") or "{}")
    return next((name for name, globs in patterns.items() if any(fnmatch.fnmatchcase(namespace, g) for g in globs)), None)


def journal(app: dict[str, Any]) -> list[dict[str, Any]]:
    """Each history entry: revision, date and actor (who synced, or « auto-sync » when Argo CD applied the Git change by itself)."""
    status = app.get("status") or {}
    history = status.get("history") or []
    last = ((status.get("operationState") or {}).get("operation") or {}).get("initiatedBy") or {}
    out = []
    for i, h in enumerate(history):
        # Older Argo CD keeps who started a sync on the last operation only.
        who = h.get("initiatedBy") or (last if i == len(history) - 1 else {})
        automated = bool(who.get("automated"))
        out.append({"id": int(h.get("id", i)), "revision": h.get("revision") or next(iter(h.get("revisions") or []), None),
                    "deployed_at": datetime.fromisoformat(h["deployedAt"]) if h.get("deployedAt") else None,
                    "actor": who.get("username") or ("auto-sync" if automated else None), "automated": automated})
    return out


async def sync(db: asyncpg.Pool, argo: httpx.AsyncClient | None = None, registries: dict[str, oci.Registry] | None = None) -> dict[str, int]:
    from periskope_scheduler.feeds import trust
    instance = env("ARGOCD_INSTANCE", "")
    paths = {r["path"]: r["id"] for r in await db.fetch("SELECT id, path FROM projects WHERE instance = $1 AND enabled", instance)}
    own_argo, own_regs = argo is None, registries is None
    argo = argo or client()
    registries = {} if registries is None else registries
    logins = oci.credentials(secret("periskope-registries") / ".dockerconfigjson")
    pubkeys = oci.keys(secret("periskope-cosign"))
    gitlab = instances().get(instance)
    before = {r["app"]: r["path"] for r in await db.fetch("SELECT d.app, p.path FROM deployments d JOIN projects p ON p.id = d.project_id WHERE d.current")}

    def registry(host: str) -> oci.Registry | None:
        if host not in registries and own_regs:
            registries[host] = oci.Registry(host, logins.get(host), verify=trust())
        return registries.get(host)

    # Labels are read in our registries only: an image Periskope does not follow may come from anywhere.
    ours = {*storage.harbor_hosts(), *logins}
    labelled = lambda host: registry(host) if host in ours else None
    try:
        resp = await argo.get("/api/v1/applications")
        resp.raise_for_status()
        apps = resp.json().get("items") or []
        rows, verified = [], 0
        for app in apps:
            path = owner(app, list(paths))
            if path is None and gitlab:
                name = (app.get("metadata") or {}).get("name")
                try:
                    path = await built_from(app, paths, gitlab.url, labelled)
                except (httpx.HTTPError, httpx.InvalidURL, ValueError, KeyError, TypeError, AttributeError) as e:
                    # Registry down, or a malformed image: the application keeps its project until the label reads again.
                    # Without the query of a URL: object storage signs its links there.
                    log.warning("image_source_unreadable", app=name, error=str(e).split("?")[0])
                    path = before.get(name)
            project = paths.get(path or "")
            entries = journal(app)
            images = []
            if project:
                for image in (app.get("status") or {}).get("summary", {}).get("images") or []:
                    ref = oci.parse(image)
                    if ref is None:
                        images.append({"ref": image, "image": None, "digest": None, "pinned": False})
                        continue
                    reg = registry(ref.host)
                    # Deployed by tag: the digest it points to now, marked unpinned (the journal itself then names no digest).
                    digest = ref.digest or (await reg.digest(ref) if reg else None)
                    images.append({"ref": image, "image": ref.image, "digest": digest, "pinned": bool(ref.digest)})
                    if digest and reg:
                        verified += await signature(db, reg, ref, digest, pubkeys)
            status = app.get("status") or {}
            where = environment(app)
            report = ((status.get("sync") or {}).get("status"), (status.get("health") or {}).get("status"), (status.get("operationState") or {}).get("phase"))
            for e in entries:
                current = e is entries[-1]
                rows.append(((app.get("metadata") or {}).get("name"), e["id"], project, e["revision"], images if current else [],
                             e["deployed_at"], e["actor"], e["automated"], current, where, *(report if current else (None, None, None))))
    finally:
        if own_argo:
            await argo.aclose()
        if own_regs:
            for r in registries.values():
                await r.aclose()
    async with db.acquire() as conn, conn.transaction():
        await conn.execute("UPDATE deployments SET current = false")
        await conn.executemany(
            "INSERT INTO deployments (app, history_id, project_id, revision, images, deployed_at, actor, automated, current, env, sync_status, health, phase)"
            " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) ON CONFLICT (app, history_id) DO UPDATE SET project_id = excluded.project_id,"
            " images = CASE WHEN excluded.current THEN excluded.images ELSE deployments.images END, actor = coalesce(excluded.actor, deployments.actor),"
            " current = excluded.current, env = excluded.env, seen_at = now(),"
            # The installer's report of the entry that runs; an entry keeps the last one it had while it ran.
            " sync_status = CASE WHEN excluded.current THEN excluded.sync_status ELSE deployments.sync_status END,"
            " health = CASE WHEN excluded.current THEN excluded.health ELSE deployments.health END,"
            " phase = CASE WHEN excluded.current THEN excluded.phase ELSE deployments.phase END", rows)
    tied = sum(1 for r in rows if r[2] and r[8])
    log.info("argocd_synced", apps=len(apps), tied=tied, signatures=verified)
    return {"apps": len(apps), "tied": tied, "signatures": verified}


async def signature(db: asyncpg.Pool, reg: oci.Registry, ref: oci.Ref, digest: str, pubkeys: dict[str, Any]) -> int:
    """Verifies a digest once it is valid (a digest never changes); an invalid one is tried again, its signature may come later."""
    if await db.fetchval("SELECT verified FROM oci_signatures WHERE image = $1 AND digest = $2", ref.image, digest):
        return 0
    if not pubkeys:
        ok, kid, why = False, None, "aucune clé publique cosign fournie à Periskope (signing.cosignKeysSecret)"
    else:
        ok, kid, why = await reg.signature(ref.repo, digest, pubkeys)
    await db.execute(
        "INSERT INTO oci_signatures (image, digest, verified, key_id, detail) VALUES ($1, $2, $3, $4, $5)"
        " ON CONFLICT (image, digest) DO UPDATE SET verified = $3, key_id = $4, detail = $5, checked_at = now()", ref.image, digest, ok, kid, why)
    return 1
