"""Keycloak bearer tokens checked on every call, and the viewer's scope built from GitLab membership."""
from __future__ import annotations

import asyncio
import json
import ssl
import time
from dataclasses import dataclass
from datetime import timedelta
from functools import partial
from typing import ClassVar

import asyncpg
import jwt
from arq.connections import ArqRedis
from fastapi import HTTPException
from periskope_core.settings import env, queue
from periskope_db import Viewer

# Lowest to highest. "auditor" reads every project without administering; "maintainer" is kept for old realms (same as viewer).
ROLES = ("viewer", "maintainer", "auditor", "admin")
MEMBERSHIP_WAIT_S = 2.0
# A cached entry this close to its end is read again in the background: someone at work never meets an expired one.
MEMBERSHIP_REFRESH_S = 300
# After a wait that brought nothing, the next calls only look: a collector that is busy or down must not slow every call.
MEMBERSHIP_RETRY_S = 10
# Cache key -> when the last fruitless wait ended.
_unanswered: dict[str, float] = {}


@dataclass
class Settings:
    issuer: str
    client_id: str

    @classmethod
    def from_env(cls) -> Settings:
        return cls(env("OIDC_ISSUER"), env("OIDC_CLIENT_ID"))


class Verifier:
    role_map: ClassVar[dict[str, str]] = {}  # replaced per instance from PERISKOPE_ROLE_MAP
    admins: ClassVar[frozenset[str]] = frozenset()  # replaced per instance from PERISKOPE_ADMINS

    def __init__(self, settings: Settings, ca_file: str | None = None):
        self.settings = settings
        self.role_map = json.loads(env("ROLE_MAP", "{}"))
        # Keycloak logins listed in the deployment repository (admins.yaml): admins whatever their roles.
        self.admins = frozenset(u.lower() for u in json.loads(env("ADMINS", "[]")))
        # JWKS cached 5 minutes; a new signing key triggers a refetch.
        ctx = ssl.create_default_context(cafile=ca_file) if ca_file else None
        self.jwks = jwt.PyJWKClient(f"{settings.issuer}/protocol/openid-connect/certs", cache_jwk_set=True, lifespan=300, ssl_context=ctx)

    async def claims(self, authorization: str | None) -> dict:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "jeton manquant")
        token = authorization[7:]
        try:
            key = await asyncio.to_thread(self.jwks.get_signing_key_from_jwt, token)
            # No audience check: Keycloak only puts the client in `aud` with an extra mapper. azp below says the token
            # was issued to Periskope's own client, which is what matters.
            claims = jwt.decode(token, key.key, algorithms=["RS256", "ES256", "PS256"], issuer=self.settings.issuer,
                                options={"require": ["exp", "iss", "sub"], "verify_aud": False})
        except jwt.PyJWTError as e:
            raise HTTPException(401, f"jeton refusé : {e}") from None
        if claims.get("azp") != self.settings.client_id:
            raise HTTPException(401, "jeton émis pour un autre client")
        return claims

    def role(self, claims: dict) -> str:
        """Client and realm roles, translated by PERISKOPE_ROLE_MAP (e.g. {"manager": "auditor", "user": "viewer"}), highest wins."""
        if (claims.get("preferred_username") or "").lower() in self.admins:
            return "admin"
        roles = set((claims.get("resource_access", {}).get(self.settings.client_id) or {}).get("roles", []))
        # A realm is often shared: its plain "admin" belongs to another application. Only periskope-* or mapped realm roles count.
        roles |= {r for r in claims.get("realm_access", {}).get("roles", []) if r.startswith("periskope-") or r in self.role_map}
        mapped = {self.role_map.get(r, r.removeprefix("periskope-")) for r in roles}
        return next((r for r in reversed(ROLES) if r in mapped), "viewer")


async def viewer(db: asyncpg.Pool, arq: ArqRedis, verifier: Verifier, claims: dict) -> Viewer:
    """The sub is the key, never the login. Visibility is GitLab membership, cached 15 min by the collectors."""
    sub, username = claims["sub"], claims.get("preferred_username") or claims["sub"]
    # An e-mail Keycloak has not verified could be anyone's: it never selects a GitLab account.
    email = claims.get("email") if claims.get("email_verified") is True else None
    role = verifier.role(claims)
    await db.execute(
        "INSERT INTO users (sub, username, email, roles, groups, last_login) VALUES ($1, $2, $3, $4, $5, now())"
        " ON CONFLICT (sub) DO UPDATE SET username = $2, email = $3, roles = $4, groups = $5, last_login = now()"
        # While rights are still being read the page asks every second: the sign-in is written again only when it changed or is a minute old.
        " WHERE users.last_login < now() - interval '1 minute' OR (users.username, users.email, users.roles, users.groups) IS DISTINCT FROM ($2, $3, $4, $5)",
        sub, username, email, [role], claims.get("groups", []),
    )
    if role == "admin":
        return Viewer(sub, username, admin=True)
    grants = await db.fetch("SELECT instance, scope_kind, scope_value, role FROM permissions WHERE subject = $1", sub)
    # Before the memberships: an admin named by hand does not wait for GitLab.
    if any(g["scope_kind"] == "all" and g["role"] == "admin" and g["instance"] is None for g in grants):
        return Viewer(sub, username, admin=True)
    namespaces: set[tuple[str, str]] = set()
    projects: set[tuple[str, int]] = set()
    maintains: set[tuple[str, str]] = set()
    pending: set[str] = set()
    slugs = [r["slug"] for r in await db.fetch("SELECT slug FROM gitlab_instances WHERE enabled")]
    for slug, found in zip(slugs, await asyncio.gather(*(membership(arq, sub, username, email, s) for s in slugs))):
        if found is None:
            pending.add(slug)
            continue
        namespaces |= {(slug, g) for g in found.get("groups", [])}
        projects |= {(slug, pid) for _, pid in found.get("projects", [])}
        # Launching and scoping follow GitLab: Maintainer or Owner of the group or project, whatever the Keycloak role.
        maintains |= {(slug, path) for path in found.get("maintains", [])}
    for g in grants:
        insts = [g["instance"]] if g["instance"] else slugs
        # "all" on an instance is the empty namespace: every project of it (see Viewer.where).
        target = {(i, "" if g["scope_kind"] == "all" else g["scope_value"] or "") for i in insts}
        if g["scope_kind"] == "project":
            projects |= {(r["instance"], r["gitlab_id"]) for r in await db.fetch(
                "SELECT instance, gitlab_id FROM projects WHERE path = $1 AND instance = ANY($2::text[])", g["scope_value"], insts)}
        elif g["scope_kind"] in ("namespace", "all"):
            namespaces |= target
        if g["role"] in ("maintainer", "admin"):
            maintains |= target
    return Viewer(sub, username, reads_all=role == "auditor", namespaces=frozenset(namespaces), projects=frozenset(projects),
                  maintains=frozenset(maintains), pending=frozenset(pending))


async def membership(arq: ArqRedis, sub: str, username: str, email: str | None, instance: str) -> dict | None:
    """Cached memberships, None while the collector has not read them. A miss asks the instance's collector at high
    priority and waits up to 2 s; an entry near its end is read again in the background."""
    key = f"members:{sub}:{instance}"
    # shortcut: a negative defer puts the job ahead of the queue; a second ARQ queue per priority would be cleaner.
    ask = partial(arq.enqueue_job, "resolve_memberships", sub, username, email, _queue_name=queue(instance), _job_id=key,
                  _defer_by=timedelta(hours=-1))
    if (raw := await arq.get(key)) is not None:
        _unanswered.pop(key, None)
        if await arq.ttl(key) < MEMBERSHIP_REFRESH_S:
            await ask()
        return json.loads(raw)
    if time.monotonic() - _unanswered.get(key, float("-inf")) < MEMBERSHIP_RETRY_S:
        return None
    await ask()
    for _ in range(int(MEMBERSHIP_WAIT_S / 0.1)):
        await asyncio.sleep(0.1)
        if (raw := await arq.get(key)) is not None:
            return json.loads(raw)
    if len(_unanswered) > 10_000:
        _unanswered.clear()
    _unanswered[key] = time.monotonic()
    return None
