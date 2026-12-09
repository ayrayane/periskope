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
from periskope_core.settings import Instance, env, instances, queue, secret
from periskope_core.versions import fixed_in, package
from periskope_db import Viewer, runs
from periskope_fixes import FIXES, FixError, Target, UserGitLab
from pydantic import BaseModel, Field

from periskope_api.dtrack import STATUS

STATE_TTL_S = 600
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
            raise HTTPException(404, "les corrections depuis Periskope ne sont pas activées pour cette instance")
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
            raise HTTPException(404, "pas de correction automatique pour cette preuve sur cette instance")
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

    @r.post("/projects/{slug}/{path:path}/cve/{key}/issue")
    async def cve_issue(slug: str, path: str, key: Annotated[str, PathParam(max_length=64)], me: Me) -> dict:
        """A confidential GitLab issue to fix one CVE in one project, opened with the person's own account, due at the correction
        deadline, naming the update that fixes it. One per project and CVE: the next person gets the link to it."""
        project = await project_row(me, slug, path)
        db = state["db"]
        known = await db.fetchrow("SELECT iid, url FROM cve_issues WHERE project_id = $1 AND key = $2", project["id"], key)
        if known:
            return {"iid": known["iid"], "url": known["url"], "existing": True}
        found = await db.fetch(
            f"SELECT f.component_name, f.component_version, f.purl, f.ghsa, f.title, f.severity, b.name AS brick, b.version AS brick_version"
            f" FROM dt_findings f JOIN dt_projects b ON b.uuid = f.project WHERE b.project_id = $1 AND f.key = $2 AND {STATUS} = 'open'"
            f" ORDER BY f.component_name, b.version", project["id"], key)
        ledger = await db.fetchrow("SELECT priority, response, deadline_at FROM vuln_ledger WHERE project_id = $1 AND key = $2 AND closed_at IS NULL",
                                   project["id"], key)
        if not found and not ledger:
            raise HTTPException(404, "CVE ouverte introuvable dans ce projet")
        inst = instance(slug)
        exploited = await db.fetchval("SELECT EXISTS (SELECT 1 FROM vuln_kev WHERE cve = $1) OR EXISTS (SELECT 1 FROM vuln_certfr WHERE cve = $1)", key)
        ids = sorted({g for x in found for g in x["ghsa"] or []})
        osv = {r["id"]: r["affected"] for r in await db.fetch("SELECT id, affected FROM vuln_osv WHERE id = ANY($1) AND affected IS NOT NULL", ids)}
        lines, fixes = [], []
        for x in found:
            pkg, fix = package(x["purl"]), None
            for g in x["ghsa"] or []:
                if pkg and x["component_version"] and g in osv and (verdict := fixed_in(osv[g], *pkg, x["component_version"]))[0] == "fixed":
                    fix = verdict[1]
                    break
            fixes.append(fix)
            lines.append(f"- `{x['component_name']}` {x['component_version']} → " + (f"**{fix}**" if fix else "version corrigée inconnue")
                         + f" (brique {x['brick']} {x['brick_version'] or ''})".rstrip())
        lines = list(dict.fromkeys(lines))
        title = found[0]["title"] if found else None
        if found and len({x["component_name"] for x in found}) == 1 and fixes[0]:
            subject = f"{key} : mettre à jour {found[0]['component_name'].split(':')[-1]} {found[0]['component_version']} → {fixes[0]}"
        else:
            subject = f"Corriger {key}"
        severity = found[0]["severity"] if found else (ledger["priority"] or "")
        base = env("PUBLIC_URL").rstrip("/")
        lookup = env("LOOKUP_URL", "").rstrip("/")
        body = "\n".join(filter(None, [
            f"**{key}**{' : ' + title if title else ''}", "",
            f"- Sévérité : {severity}" + (" · **exploitée** (KEV ou CERT-FR)" if exploited else ""),
            f"- Échéance de correction : {ledger['deadline_at']:%d/%m/%Y}" if ledger and ledger["deadline_at"] else None,
            "", "**À mettre à jour**" if lines else None, *lines, "",
            f"[Fiche dans Periskope]({base}/vulnerabilites/cve/{quote(key)})" + (f" · [Vulnerability-Lookup]({lookup}/vuln/{quote(key)})" if lookup else ""),
            "", f"_Ouverte depuis Periskope par @{me.username}. Une dépendance transitive se met à jour par celle qui l'apporte._"]))
        gl = client(inst, await need_login(me, slug))
        try:
            made = await gl.call("POST", f"/projects/{project['gitlab_id']}/issues", json={
                "title": subject[:255], "description": body, "confidential": True, "labels": "sécurité,CVE",
                **({"due_date": ledger["deadline_at"].date().isoformat()} if ledger and ledger["deadline_at"] else {})})
        except FixError as e:
            raise HTTPException(e.status if e.status in (403, 404, 409) else 502, str(e)) from None
        finally:
            await gl.aclose()
        # Two people at once: the first one kept; the second issue exists in GitLab and the audit says so.
        await db.execute("INSERT INTO cve_issues (project_id, key, iid, url, created_by) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                         project["id"], key, made["iid"], made["web_url"], me.username)
        await audit(me, "cve.issue", f"{slug}:{path}", after={"key": key, "iid": made["iid"], "url": made["web_url"]})
        return {"iid": made["iid"], "url": made["web_url"], "existing": False}

    return r
