"""« Corriger dans GitLab »: a person connects their own GitLab account (OAuth, PKCE), previews a fix, then applies it
as themselves. Periskope's service token stays read-only; the person's token lives only as long as GitLab grants it,
encrypted in Valkey, bound to their Keycloak identity.

No `from __future__ import annotations` here: FastAPI resolves the closure-local dependencies from real annotations."""

import base64
import hashlib
import hmac
import json
import re
import secrets
from datetime import timedelta
from typing import Annotated, Any
from urllib.parse import quote, urlencode

import httpx
from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, Response
from fastapi import Path as PathParam
from fastapi.responses import RedirectResponse
from periskope_core.recipes import recipe
from periskope_core.settings import Instance, env, instances, queue, secret
from periskope_db import Viewer, runs
from periskope_db.vulns import STATUS
from periskope_fixes import FIXES, FixError, Target, UserGitLab
from pydantic import BaseModel, Field

from periskope_api.dtrack import EXPLOITED, IN_FORCE, JOIN_FEEDS, osv_records, plan

STATE_TTL_S = 600
SEVERITY = {"critical": "critique", "high": "haute", "medium": "moyenne", "low": "basse"}
# Ties the GitLab answer to the browser that asked: a login link sent to someone else completes nothing.
BIND_COOKIE = "periskope_fixit"
# Premium and Ultimate fixes need a licensed instance; CE has neither feature.
NEEDS_LICENCE = {"Premium", "Ultimate"}


def _secret_text(name: str, key: str) -> str | None:
    path = secret(name) / key
    return path.read_text().strip() if path.exists() else None


def enabled(slug: str) -> Instance | None:
    """The instance, when people may act in it from Periskope with their own GitLab account."""
    found = instances().get(slug)
    return found if found and found.fixes and _secret_text(f"gitlab-oauth-{slug}", "client_id") else None


def router(state: dict[str, Any], current, audit, project_row) -> APIRouter:
    Me = Annotated[Viewer, Depends(current)]
    r = APIRouter(prefix="/api/v1")

    def instance(slug: str) -> Instance:
        found = enabled(slug)
        if found is None:
            raise HTTPException(404, "les corrections depuis Periskope ne sont pas activées pour ce workspace")
        return found

    def cipher() -> Fernet:
        key = _secret_text("periskope-fixit", "key")
        if not key:
            raise HTTPException(503, "clé de chiffrement des jetons GitLab absente")
        return Fernet(key.encode())

    def redirect_uri(slug: str) -> str:
        return f"{env('PUBLIC_URL').rstrip('/')}/api/v1/fixit/{slug}/callback"

    async def user_token(me: Viewer, slug: str) -> str | None:
        raw = await state["arq"].get(f"gitlab-user:{me.sub}:{slug}")
        if raw is None:
            return None
        try:
            return cipher().decrypt(raw).decode()
        except InvalidToken:
            return None

    def client(inst: Instance, token: str) -> UserGitLab:
        return UserGitLab(inst.url, token, verify=inst.ca_file or True)

    async def target(gl: UserGitLab, project: dict, inst: Instance) -> Target:
        me_gitlab = await gl.call("GET", "/user")
        link = f"{env('PUBLIC_URL').rstrip('/')}/p/{project['instance']}/{project['path']}"
        return Target(project_id=project["gitlab_id"], path=project["path"], default_branch=project["default_branch"] or "main",
                      username=me_gitlab["username"], link=link, enterprise=inst.enterprise)

    async def fixable(me: Viewer, slug: str, path: str, check: str) -> tuple[dict, Instance, Any]:
        project = await project_row(me, slug, path)
        if not me.can_maintain(slug, path):
            raise HTTPException(403, "corriger un projet est réservé à ses Maintainers dans GitLab")
        inst = instance(slug)
        f = FIXES.get(check)
        if f is None or (f.needs in NEEDS_LICENCE and not inst.enterprise):
            raise HTTPException(404, "pas de correction automatique pour cette preuve sur ce workspace")
        return project, inst, f

    async def need_login(me: Viewer, slug: str) -> str:
        token = await user_token(me, slug)
        if token is None:
            # 428, not 401 (that one means the Keycloak session) nor 409 (a fix that conflicts with the repository).
            raise HTTPException(428, "connectez-vous d'abord à GitLab pour corriger avec votre compte")
        return token

    @r.get("/fixit/{slug}/status")
    async def status(slug: str, me: Me) -> dict:
        instance(slug)
        return {"connected": await user_token(me, slug) is not None}

    class Login(BaseModel):
        return_to: str = Field("/", max_length=500)

    @r.post("/fixit/{slug}/login")
    async def login(slug: str, body: Login, me: Me, response: Response) -> dict:
        inst = instance(slug)
        # Only a path of this application: never an open redirect.
        back = body.return_to if re.match(r"^/(?![/\\])", body.return_to) else "/"
        verifier = secrets.token_urlsafe(48)
        nonce = secrets.token_urlsafe(24)
        bind = secrets.token_urlsafe(24)
        await state["arq"].set(f"oauth:{nonce}", json.dumps({"sub": me.sub, "slug": slug, "verifier": verifier, "back": back,
                                                             "bind": hashlib.sha256(bind.encode()).hexdigest()}), ex=STATE_TTL_S)
        response.set_cookie(BIND_COOKIE, bind, max_age=STATE_TTL_S, path="/api/v1/fixit", secure=True, httponly=True, samesite="lax")
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        query = urlencode({"client_id": _secret_text(f"gitlab-oauth-{slug}", "client_id"), "redirect_uri": redirect_uri(slug), "response_type": "code",
                           "scope": "api", "state": nonce, "code_challenge": challenge, "code_challenge_method": "S256"})
        return {"url": f"{inst.url.rstrip('/')}/oauth/authorize?{query}"}

    @r.get("/fixit/{slug}/callback")
    async def callback(slug: str, state_: Annotated[str, Query(alias="state")] = "", code: str = "",
                       bind: Annotated[str, Cookie(alias=BIND_COOKIE)] = "") -> RedirectResponse:
        # No bearer here (GitLab redirects the browser): the single-use state is what ties this code to a Keycloak user.
        raw = await state["arq"].getdel(f"oauth:{state_}") if state_ else None
        if raw is None:
            raise HTTPException(400, "lien de connexion expiré ou déjà utilisé : recommencez depuis Periskope")
        pending = json.loads(raw)
        if not hmac.compare_digest(hashlib.sha256(bind.encode()).hexdigest(), pending["bind"]):
            raise HTTPException(400, "connexion GitLab commencée dans un autre navigateur : recommencez depuis Periskope")
        if pending["slug"] != slug or not code:
            raise HTTPException(400, "réponse GitLab incomplète")
        inst = instance(slug)
        async with httpx.AsyncClient(verify=inst.ca_file or True, timeout=20) as http:
            resp = await http.post(f"{inst.url.rstrip('/')}/oauth/token", data={
                "client_id": _secret_text(f"gitlab-oauth-{slug}", "client_id"), "client_secret": _secret_text(f"gitlab-oauth-{slug}", "client_secret"),
                "code": code, "grant_type": "authorization_code", "redirect_uri": redirect_uri(slug), "code_verifier": pending["verifier"]})
        if resp.status_code != 200:
            raise HTTPException(502, "GitLab a refusé la connexion")
        token = resp.json()
        # The refresh token is dropped: when the access token expires, the person connects again.
        ttl = max(60, int(token.get("expires_in") or 7200) - 60)
        await state["arq"].set(f"gitlab-user:{pending['sub']}:{slug}", cipher().encrypt(token["access_token"].encode()), ex=ttl)
        return RedirectResponse(pending["back"], status_code=302)

    @r.post("/fixit/{slug}/logout", status_code=204)
    async def logout(slug: str, me: Me) -> None:
        await state["arq"].delete(f"gitlab-user:{me.sub}:{slug}")

    @r.get("/projects/{slug}/{path:path}/fixes")
    async def list_fixes(slug: str, path: str, me: Me) -> dict:
        project = await project_row(me, slug, path)
        found = instances().get(slug)
        on = enabled(slug) is not None
        results = {}
        if on and project["last_run_id"]:
            results = await state["db"].fetchval("SELECT results FROM runs WHERE id = $1", project["last_run_id"]) or {}
        items = [{"check": f.check, "kind": f.kind, "label": f.label, "needs": f.needs} for f in FIXES.values()
                 if results.get(f.check, {}).get("status") == "fail" and not (f.needs in NEEDS_LICENCE and not found.enterprise)]
        return {"enabled": on, "can_fix": on and me.can_maintain(slug, path),
                "connected": on and await user_token(me, slug) is not None, "items": items}

    @r.post("/projects/{slug}/{path:path}/fixes/{check}/preview")
    async def preview(slug: str, path: str, check: str, me: Me) -> dict:
        project, inst, f = await fixable(me, slug, path, check)
        gl = client(inst, await need_login(me, slug))
        try:
            return {"check": check, "kind": f.kind, "label": f.label, **await f.preview(gl, await target(gl, project, inst))}
        except FixError as e:
            raise HTTPException(e.status if e.status in (403, 404, 409) else 502, str(e)) from None
        finally:
            await gl.aclose()

    @r.post("/projects/{slug}/{path:path}/fixes/{check}")
    async def apply(slug: str, path: str, check: str, me: Me) -> dict:
        project, inst, f = await fixable(me, slug, path, check)
        gl = client(inst, await need_login(me, slug))
        try:
            result = await f.apply(gl, await target(gl, project, inst))
        except FixError as e:
            await audit(me, "fix.refused", f"{slug}:{path}", after={"check": check, "reason": str(e)})
            raise HTTPException(e.status if e.status in (403, 404, 409) else 502, str(e)) from None
        finally:
            await gl.aclose()
        await audit(me, "fix.apply", f"{slug}:{path}", after={"check": check, "kind": f.kind, "url": result.get("url")})
        if f.kind == "setting":
            # A setting changes the evidence right away: measure it again. A merge request waits for its merge (webhook).
            try:
                run_id = await runs.create(state["db"], project["id"], project["default_branch"] or "main", "user", me.username)
                await state["arq"].enqueue_job("run_analysis", run_id, _queue_name=queue(slug), _job_id=f"run:{run_id}", _defer_by=timedelta(hours=-1))
                result["run"] = run_id
            except runs.AlreadyActive as e:
                result["run"] = e.run_id
        return {"check": check, "kind": f.kind, **result}

    async def issue_of(project_id: int, key: str) -> dict | None:
        """The issue already opened for this CVE in this project."""
        row = await state["db"].fetchrow("SELECT iid, url FROM cve_issues WHERE project_id = $1 AND key = $2", project_id, key)
        return {**dict(row), "existing": True} if row else None

    @r.post("/projects/{slug}/{path:path}/cve/{key}/issue")
    async def cve_issue(slug: str, path: str, key: Annotated[str, PathParam(max_length=64)], me: Me) -> dict:
        """A confidential GitLab issue to fix one CVE in one project, opened with the person's own account, due at the correction
        deadline, with the update that fixes it and its commands. The issue is also that of the other CVEs this update removes: the next
        person gets the link to it."""
        project = await project_row(me, slug, path)
        db = state["db"]
        if known := await issue_of(project["id"], key):
            return known
        # Every open CVE of the components that carry this one, in the versions that run.
        found = await db.fetch(
            f"SELECT f.component_name AS component, f.component_version AS version, min(f.purl) AS purl, string_agg(DISTINCT b.name || coalesce(' ' || b.version, ''), ', ') AS bricks,"
            f" jsonb_agg(DISTINCT jsonb_build_object('key', f.key, 'title', f.title, 'severity', f.severity, 'exploited', {EXPLOITED}, 'ghsa', to_jsonb(f.ghsa))) AS keys"
            f" FROM {IN_FORCE[0]} {JOIN_FEEDS} WHERE {IN_FORCE[1]} AND b.project_id = $1 AND {STATUS} = 'open' GROUP BY 1, 2 HAVING bool_or(f.key = $2) ORDER BY 1, 2",
            project["id"], key)
        osv = await osv_records(db, {g for x in found for k in x["keys"] for g in k["ghsa"] or []})
        updates = [{**x, **plan(osv, x["purl"], x["version"], x["keys"], key)} for x in found]
        for u in updates:
            u["how"] = recipe(u["purl"], u["component"], u["version"], u["target"], [k["key"] for k in u["keys"] if k["gone"] or not u["target"]])
        # The issue is also that of the other CVEs these updates remove (all of them when the image is rebuilt); one they leave keeps the
        # right to its own.
        keys = sorted({k["key"] for u in updates for k in u["keys"] if k["gone"] or u["how"] and not u["target"]} | {key}, key=lambda k: (k != key, k))
        ledger = await db.fetchrow("SELECT min(deadline_at) AS deadline_at, min(priority) FILTER (WHERE key = $2) AS priority FROM vuln_ledger"
                                   " WHERE project_id = $1 AND key = ANY($3) AND closed_at IS NULL HAVING count(*) > 0", project["id"], key, keys)
        if not found and not ledger:
            raise HTTPException(404, "CVE ouverte introuvable dans ce projet")
        inst = instance(slug)
        this = next((k for u in updates for k in u["keys"] if k["key"] == key), None)
        others = f" (et {len(keys) - 1} autre{'s' if len(keys) > 2 else ''} CVE)" if len(keys) > 1 else ""
        first = updates[0] if len(updates) == 1 else None
        # These names come from SBOMs and end up in text GitLab interprets: on one line, or « /assign » in one of them would be obeyed.
        flat = lambda s: " ".join((s or "").replace("`", "'").split())
        subject = f"Mettre à jour {flat(first['component']).split(':')[-1]} {flat(first['version'])} → {first['target']} : {key}{others}" if first and first["target"] else f"Corriger {key}"
        base = env("PUBLIC_URL").rstrip("/")
        lookup = env("LOOKUP_URL", "").rstrip("/")
        severity = SEVERITY.get(this["severity"] if this else ledger["priority"], "inconnue")
        body = [f"**{key}**{' : ' + flat(this['title']) if this and this['title'] else ''}", "",
                f"- Sévérité : {severity}{' · **exploitée** (KEV ou CERT-FR)' if this and this['exploited'] else ''}"]
        if ledger and ledger["deadline_at"]:
            body.append(f"- Échéance de correction : {ledger['deadline_at']:%d/%m/%Y}")
        for u in updates:
            body += ["", f"### `{flat(u['component'])} {flat(u['version'])}` → " + (f"**{u['target']}**{' (version majeure : à tester avant de livrer)' if u['major'] else ''}" if u["target"] else "version corrigée inconnue"),
                     f"Dans `{flat(u['bricks'])}`." + (f" Corrige {', '.join(k['key'] for k in u['keys'] if k['gone'])}." if u["target"] else ""),
                     *([f"{', '.join(k['key'] for k in u['keys'] if k['fix'] == 'fixed' and not k['gone'])} : il faut la {u['beyond']}, une version majeure à planifier."] if u["beyond"] else [])]
            for t in u["how"]["tools"] if u["how"] else []:
                body += ["", f"<details><summary>{t['tool']} ({t['hint']})</summary>", "",
                         *([f"Qui l'apporte : `{t['who']}`", ""] if t["who"] else []),
                         *(line for c in t["cases"] for line in (f"{c['when']} (`{c['file']}`)" + (f", puis `{c['then']}`" if c.get("then") else "") + " :", "", "```", c["code"], "```", "")), "</details>"]
        body += ["", f"[Fiche dans Periskope]({base}/vulnerabilites/cve/{quote(key)})" + (f" · [Vulnerability-Lookup]({lookup}/vuln/{quote(key)})" if lookup else ""),
                 "", f"_Ouverte depuis Periskope par @{me.username}._"]
        token = await need_login(me, slug)
        # One at a time in a project: two clicks at once, or two people, would open two issues for the same update.
        turn = f"cve-issue:{project['id']}"
        if not await state["arq"].set(turn, 1, nx=True, ex=60):
            raise HTTPException(409, "une issue est déjà en cours de création pour ce projet : réessayez dans un instant")
        gl = client(inst, token)
        try:
            if known := await issue_of(project["id"], key):
                return known
            made = await gl.call("POST", f"/projects/{project['gitlab_id']}/issues", json={
                "title": subject[:255], "description": "\n".join(body), "confidential": True, "labels": "sécurité,CVE",
                **({"due_date": ledger["deadline_at"].date().isoformat()} if ledger and ledger["deadline_at"] else {})})
            await db.execute("INSERT INTO cve_issues (project_id, key, iid, url, created_by, state, read_at) SELECT $1, k, $3, $4, $5, 'opened', now()"
                             " FROM unnest($2::text[]) k ON CONFLICT DO NOTHING", project["id"], keys, made["iid"], made["web_url"], me.username)
        except FixError as e:
            raise HTTPException(e.status if e.status in (403, 404, 409) else 502, str(e)) from None
        finally:
            await gl.aclose()
            await state["arq"].delete(turn)
        await audit(me, "cve.issue", f"{slug}:{path}", after={"key": key, "iid": made["iid"], "url": made["web_url"]})
        return {"iid": made["iid"], "url": made["web_url"], "existing": False}

    return r
