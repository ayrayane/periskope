"""From a Keycloak token to what a user may see: token checks, role, and the scope built from GitLab memberships."""
import asyncio
import json
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from periskope_api import auth
from periskope_api.auth import Settings, Verifier, manages, viewer
from periskope_core.settings import Instance
from periskope_db import connect
from periskope_db.bootstrap import bootstrap

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
SETTINGS = Settings(issuer="https://kc.test/realms/periskope", client_id="periskope")


class Keys:
    def get_signing_key_from_jwt(self, token):
        return type("K", (), {"key": KEY.public_key()})()


def verifier():
    v = Verifier.__new__(Verifier)
    v.settings, v.jwks = SETTINGS, Keys()
    return v


def token(**over):
    claims = {"iss": SETTINGS.issuer, "aud": "account", "azp": "periskope", "sub": "u-1", "exp": int(time.time()) + 60,
              "preferred_username": "alice", "email": "alice@corp.test", "email_verified": True, **over}
    return "Bearer " + jwt.encode({k: v for k, v in claims.items() if v is not None}, KEY, algorithm="RS256")


@pytest.mark.parametrize("bad", [
    None, "Basic abc", token(iss="https://evil.test/realms/x"), token(exp=int(time.time()) - 10),
    token(azp="another-client"), token(sub=None),
])
def test_refused_tokens(bad):
    with pytest.raises(HTTPException) as e:
        asyncio.run(verifier().claims(bad))
    assert e.value.status_code == 401 and e.value.headers == {"WWW-Authenticate": 'Bearer realm="periskope"'}


def test_accepted_token_and_role():
    v = verifier()
    claims = asyncio.run(v.claims(token(resource_access={"periskope": {"roles": ["maintainer"]}})))
    assert claims["sub"] == "u-1" and v.role(claims) == "maintainer"
    assert v.role({"realm_access": {"roles": ["periskope-admin", "viewer"]}}) == "admin"
    # Another application's realm roles grant nothing here.
    assert v.role({"realm_access": {"roles": ["admin", "auditor"]}}) == "viewer"
    assert v.role({}) == "viewer"


class Arq:
    """Cached memberships per user, and a record of the resolution jobs the API asks for."""
    def __init__(self, members, ttl=900, answer=None):
        self.members, self.jobs, self.left, self.answer = members, [], ttl, answer or {}

    async def get(self, key):
        return json.dumps(self.members[key]).encode() if key in self.members else None

    async def ttl(self, key):
        return self.left

    async def enqueue_job(self, name, *args, **kw):
        self.jobs.append((name, args))
        # What the collector writes once asked, if it answers at all.
        self.members.update(self.answer)


@pytest.fixture(autouse=True)
def short_wait(monkeypatch):
    monkeypatch.setattr(auth, "MEMBERSHIP_WAIT_S", 0.2)


INSTANCE = Instance(slug="gl", name="GitLab", url="https://gitlab.test", tracked_namespaces=["team-a"])


def scope(database_url, claims, members=None, arq=None):
    arq = arq or Arq(members or {})

    async def run():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        v = await viewer(pool, arq, verifier(), claims)
        await pool.close()
        return v, arq
    return asyncio.run(run())


def test_scope_comes_from_gitlab_memberships(database_url):
    sub = f"u-{uuid.uuid4().hex}"
    v, _ = scope(database_url, {"sub": sub, "preferred_username": "alice", "email": "a@corp.test", "email_verified": True,
                                "resource_access": {"periskope": {"roles": ["maintainer"]}}},
                 {f"members:{sub}:gl": {"groups": ["team-a", "team-b"], "projects": [["x/lib", 42]], "maintains": ["team-a"]}})
    assert not v.admin and not v.reads_all and v.namespaces == frozenset({("gl", "team-a"), ("gl", "team-b")})
    # Launching follows the GitLab level, not the Keycloak role: Maintainer of team-a, a mere member of team-b.
    assert v.projects == frozenset({("gl", 42)}) and v.maintains == frozenset({("gl", "team-a")})


def test_memberships_still_being_read_are_reported(database_url):
    sub = f"u-{uuid.uuid4().hex}"
    claims, arq = {"sub": sub, "preferred_username": "alice"}, Arq({})
    # The collector has not answered within the wait: the scope says so instead of passing for empty.
    v, _ = scope(database_url, claims, arq=arq)
    assert v.pending == frozenset({"gl"}) and not v.namespaces and len(arq.jobs) == 1
    # Asked again at once: a look at the cache, no second job and no second wait.
    v, _ = scope(database_url, claims, arq=arq)
    assert v.pending == frozenset({"gl"}) and len(arq.jobs) == 1
    arq.members[f"members:{sub}:gl"] = {"groups": ["team-a"], "projects": []}
    v, _ = scope(database_url, claims, arq=arq)
    assert not v.pending and v.namespaces == frozenset({("gl", "team-a")})


def test_answer_during_the_wait_and_no_gitlab_account(database_url):
    sub = f"u-{uuid.uuid4().hex}"
    # The collector answers while the API waits. Someone without a GitLab account gets an empty answer, which is an answer.
    arq = Arq({}, answer={f"members:{sub}:gl": {"groups": [], "projects": []}})
    v, _ = scope(database_url, {"sub": sub, "preferred_username": "nobody"}, arq=arq)
    assert not v.pending and not v.namespaces and not v.projects and len(arq.jobs) == 1


def test_entry_near_its_end_is_read_again(database_url):
    sub = f"u-{uuid.uuid4().hex}"
    members = {f"members:{sub}:gl": {"groups": ["team-a"], "projects": []}}
    fresh, ending = Arq(dict(members)), Arq(dict(members), ttl=120)
    for arq in (fresh, ending):
        v, _ = scope(database_url, {"sub": sub, "preferred_username": "alice"}, arq=arq)
        assert v.namespaces == frozenset({("gl", "team-a")}) and not v.pending
    # Both are served from the cache; only the entry about to expire is asked again, in the background.
    assert not fresh.jobs and [name for name, _ in ending.jobs] == ["resolve_memberships"]


def test_unverified_email_never_reaches_gitlab(database_url):
    sub = f"u-{uuid.uuid4().hex}"
    v, arq = scope(database_url, {"sub": sub, "preferred_username": "mallory", "email": "victim@corp.test", "email_verified": False})
    assert v.namespaces == frozenset() and arq.jobs and arq.jobs[0][1][2] is None


def test_admins_listed_in_the_deployment(monkeypatch):
    monkeypatch.setenv("PERISKOPE_ADMINS", '["Alice.Martin"]')
    v = Verifier(SETTINGS)
    # Keycloak lowercases logins: the list is read the same way, whatever the case written in it.
    assert v.role({"preferred_username": "alice.martin", "realm_access": {"roles": ["user"]}}) == "admin"
    assert v.role({"preferred_username": "bob", "realm_access": {"roles": ["admin"]}}) == "viewer"


def test_workspace_roles_mapped(database_url, monkeypatch):
    monkeypatch.setenv("PERISKOPE_ROLE_MAP", '{"manager": "auditor", "user": "viewer"}')
    v = verifier()
    v.role_map = {"manager": "auditor", "user": "viewer"}
    assert v.role({"realm_access": {"roles": ["manager", "offline_access"]}}) == "auditor"
    assert v.role({"realm_access": {"roles": ["user"]}}) == "viewer"
    sub = f"u-{uuid.uuid4().hex}"

    async def run():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        manager = await viewer(pool, Arq({}), v, {"sub": sub, "preferred_username": "marie", "realm_access": {"roles": ["manager"]}})
        await pool.close()
        return manager
    manager = asyncio.run(run())
    # A manager reads everything, administers nothing.
    assert manager.reads_all and not manager.admin and manager.where() == ("true", [])


def test_manages_reads_the_workspace_groups():
    served = ["gl", "beta"]
    assert manages({"groups": ["/gl.manager"]}, served) == {"gl"}            # Keycloak's default: the full path
    assert manages({"groups": ["/platform/GL.Manager", "beta.user"]}, served) == {"gl"}  # a subgroup, any case; .user grants nothing here
    assert manages({"groups": ["/other.manager"]}, served) == frozenset()    # a workspace this deployment does not serve
    assert manages({"groups": ["gl.managers", "gl"]}, served) == frozenset()
    assert manages({}, served) == frozenset()                                # no group mapper on the client: no claim at all


def test_workspace_manager_reads_its_workspace_only(database_url):
    v = verifier()
    sub = f"u-{uuid.uuid4().hex}"

    async def run():
        pool = await connect(database_url)
        await bootstrap(pool, {"gl": INSTANCE})
        manager = await viewer(pool, Arq({}), v, {"sub": sub, "preferred_username": "marie", "groups": ["/gl.manager", "/elsewhere.manager"]})
        await pool.close()
        return manager
    manager = asyncio.run(run())
    # Reads one workspace: neither global reading, nor administration, nor the cyber cell's rights.
    assert manager.read_instances == {"gl"} and not (manager.reads_all or manager.admin or manager.cert or manager.maintains)
    assert manager.where()[1][-1] == ["gl"]
