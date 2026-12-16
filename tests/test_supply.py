"""Argo CD's journal tied to the GitLab projects, and the cosign signature of each running digest verified by Periskope against the
organisation's public key, through a fake registry holding a real ECDSA signature."""
import asyncio
import base64
import hashlib
import json
import os
import sys

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from periskope_db import connect, deployments

sys.path.insert(0, os.path.dirname(__file__))
from test_integration import client, db  # noqa: F401 (fixtures)

GOOD, OTHER = "sha256:" + "a" * 64, "sha256:" + "b" * 64
KEY = ec.generate_private_key(ec.SECP256R1())
STRANGER = ec.generate_private_key(ec.SECP256R1())


def signed(digest: str, key=KEY, about: str | None = None) -> tuple[dict, bytes]:
    """A cosign classic signature manifest and its payload blob: the payload names the digest, the annotation signs the payload."""
    payload = json.dumps({"critical": {"identity": {"docker-reference": "registry.test/team-a/app"}, "image": {"docker-manifest-digest": about or digest},
                                       "type": "cosign container image signature"}, "optional": None}).encode()
    sig = base64.b64encode(key.sign(payload, ec.ECDSA(hashes.SHA256()))).decode()
    layer = "sha256:" + hashlib.sha256(payload).hexdigest()
    return {"schemaVersion": 2, "layers": [{"digest": layer, "annotations": {"dev.cosignproject.cosign/signature": sig}}]}, payload


def registry(signatures: dict[str, tuple[dict, bytes]], tags: dict[str, str]) -> httpx.MockTransport:
    blobs = {m["layers"][0]["digest"]: payload for m, payload in signatures.values()}

    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith(".sig"):
            digest = path.rsplit("/", 1)[1].removesuffix(".sig").replace("-", ":", 1)
            return httpx.Response(200, json=signatures[digest][0]) if digest in signatures else httpx.Response(404)
        if "/blobs/" in path:
            return httpx.Response(200, content=blobs[path.rsplit("/", 1)[1]])
        if "/manifests/" in path and (tag := path.rsplit("/", 1)[1]) in tags:
            return httpx.Response(200, json={}, headers={"Docker-Content-Digest": tags[tag]})
        return httpx.Response(404)
    return httpx.MockTransport(handle)


def app(name: str, images: list[str], *, annotation: str | None = None, history=None) -> dict:
    return {"metadata": {"name": name, "annotations": {"periskope.io/project": annotation} if annotation else {}},
            "status": {"summary": {"images": images}, "history": history or [
                {"id": 1, "revision": "1" * 40, "deployedAt": "2026-12-01T10:00:00Z", "initiatedBy": {"username": "c.martin"}},
                {"id": 2, "revision": "2" * 40, "deployedAt": "2026-12-07T09:00:00Z", "initiatedBy": {"automated": True}}]}}


def test_journal_and_signatures(client, database_url, tmp_path, monkeypatch):  # noqa: F811
    from periskope_scheduler import argocd, oci
    keys = tmp_path / "periskope-cosign"
    keys.mkdir()
    (keys / "cosign.pub").write_bytes(KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    monkeypatch.setenv("PERISKOPE_ARGOCD_INSTANCE", "gl")
    apps = {"items": [
        # Tied by its image path (GitLab's registry), pinned and signed with our key.
        app("app-prod", [f"registry.test/team-a/app@{GOOD}"]),
        # Tied by its annotation, deployed by tag; the digest the tag points to is signed, but by another key.
        app("lib-prod", ["registry.test/team-a/sub/lib:3.0"], annotation="team-a/sub/lib"),
        # Deploys nothing Periskope follows.
        app("other", ["registry.test/elsewhere/x@" + GOOD]),
    ]}
    argo = httpx.AsyncClient(base_url="https://argo.test", transport=httpx.MockTransport(lambda r: httpx.Response(200, json=apps)))
    sigs = {GOOD: signed(GOOD), OTHER: signed(OTHER, key=STRANGER)}
    reg = oci.Registry("registry.test", None, transport=registry(sigs, {"3.0": OTHER}))

    async def run():
        pool = await connect(database_url)
        await pool.execute("TRUNCATE deployments, oci_signatures")
        done = await argocd.sync(pool, argo, {"registry.test": reg})
        app_id = await pool.fetchval("SELECT id FROM projects WHERE path = 'team-a/app'")
        lib_id = await pool.fetchval("SELECT id FROM projects WHERE path = 'team-a/sub/lib'")
        out = (done, await deployments.deployed(pool, app_id), await deployments.deployed(pool, lib_id))
        await pool.close()
        return out

    done, app_now, lib_now = asyncio.run(run())
    assert done == {"apps": 3, "tied": 2, "signatures": 2}
    a = app_now[0]
    assert (a["app"], a["revision"], a["actor"], a["automated"], a["entries"]) == ("app-prod", "2" * 40, "auto-sync", True, 2)
    assert a["images"][0]["pinned"] and a["signatures"][0]["verified"] and a["signatures"][0]["key_id"] == "cosign.pub"
    lib = lib_now[0]
    assert not lib["images"][0]["pinned"] and lib["images"][0]["digest"] == OTHER
    assert not lib["signatures"][0]["verified"] and "invalide" in lib["signatures"][0]["detail"]


def test_a_signature_of_another_digest_proves_nothing():
    from periskope_scheduler import oci
    copied = {GOOD: signed(GOOD, about=OTHER)}
    reg = oci.Registry("registry.test", None, transport=registry(copied, {}))
    pubkeys = {"cosign.pub": KEY.public_key()}
    ok, _, why = asyncio.run(reg.signature("team-a/app", GOOD, pubkeys))
    assert not ok and "autre digest" in why
    assert asyncio.run(oci.Registry("registry.test", None, transport=registry({}, {})).signature("team-a/app", GOOD, pubkeys))[2] == "aucune signature cosign à côté de l'image"


def test_storage_policies_and_installer_report(client, database_url, tmp_path, monkeypatch):  # noqa: F811
    """Harbor: an immutable-tag rule over every repository and tag, and the push of what runs in the project's log; Nexus: a release
    repository that refuses a redeploy. Argo CD: the environment annotation and the installer's report of the entry that runs."""
    from periskope_scheduler import argocd, storage
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    (tmp_path / "instances.json").write_text('[{"slug": "gl", "name": "GitLab", "url": "https://gitlab.test"}]')
    monkeypatch.setenv("PERISKOPE_INSTANCES_FILE", str(tmp_path / "instances.json"))
    monkeypatch.setenv("PERISKOPE_ARGOCD_INSTANCE", "gl")
    monkeypatch.setenv("PERISKOPE_HARBOR_HOSTS", "registry.test")
    monkeypatch.setenv("PERISKOPE_NEXUS_URL", "https://nexus.test")
    monkeypatch.setenv("PERISKOPE_NEXUS_REPOSITORIES", "maven-releases,maven-snapshots")
    prod = app("app-prod", [f"registry.test/team-a/app@{GOOD}"])
    prod["metadata"]["annotations"]["periskope.io/environment"] = "prod"
    prod["status"] |= {"sync": {"status": "Synced"}, "health": {"status": "Healthy"}, "operationState": {"phase": "Succeeded"}}
    argo = httpx.AsyncClient(base_url="https://argo.test", transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"items": [prod]})))

    def harbor(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/immutabletagrules"):
            return httpx.Response(200, json=[{"disabled": False, "tag_selectors": [{"pattern": "**", "decoration": "matches"}],
                                              "scope_selectors": {"repository": [{"pattern": "**", "decoration": "repoMatches"}]}}])
        if request.url.path.endswith("/logs"):
            return httpx.Response(200, json=[{"operation": "create", "resource": "team-a/app:1.2"}])
        return httpx.Response(404)

    def nexus(request: httpx.Request) -> httpx.Response:
        policy = "ALLOW_ONCE" if request.url.path.endswith("/maven-releases") else "ALLOW"
        return httpx.Response(200, json={"name": request.url.path.rsplit("/", 1)[1], "storage": {"writePolicy": policy}})

    clients = {"registry.test": httpx.AsyncClient(base_url="https://registry.test", transport=httpx.MockTransport(harbor)),
               "nexus.test": httpx.AsyncClient(base_url="https://nexus.test", transport=httpx.MockTransport(nexus))}

    async def run():
        pool = await connect(database_url)
        await pool.execute("TRUNCATE deployments, oci_signatures, registry_policies")
        await argocd.sync(pool, argo, {"registry.test": oci_registry()})
        await storage.sync(pool, clients)
        app_id = await pool.fetchval("SELECT id FROM projects WHERE path = 'team-a/app'")
        out = (await deployments.deployed(pool, app_id), await deployments.storage(pool, app_id))
        await pool.close()
        return out

    running, kept = asyncio.run(run())
    a = running[0]
    assert (a["env"], a["sync_status"], a["health"], a["phase"]) == ("prod", "Synced", "Healthy", "Succeeded")
    assert {(k["kind"], k["name"]): (k["immutable"], k["audit"]) for k in kept} == {
        ("harbor", "team-a"): (True, True), ("nexus", "maven-releases"): (True, None), ("nexus", "maven-snapshots"): (False, None)}


def oci_registry():
    from periskope_scheduler import oci
    return oci.Registry("registry.test", None, transport=registry({GOOD: signed(GOOD)}, {}))


def test_environment_from_the_annotation_else_the_namespace(monkeypatch):
    """One cluster for every environment: the destination namespace says test or prod; the annotation still wins."""
    from periskope_scheduler import argocd
    monkeypatch.setenv("PERISKOPE_ARGOCD_ENVIRONMENTS", json.dumps({"test": ["*-test", "recette-*"], "prod": ["*-prod"]}))
    at = lambda ns, note=None: argocd.environment({"metadata": {"annotations": {argocd.ENVIRONMENT: note} if note else {}},
                                                   "spec": {"destination": {"namespace": ns}}})
    assert (at("cms-test"), at("recette-cms"), at("cms-prod"), at("cms-dev"), at("cms-prod", "test")) == ("test", "test", "prod", None, "test")
    monkeypatch.setenv("PERISKOPE_ARGOCD_ENVIRONMENTS", "{}")
    assert at("cms-prod") is None


def test_a_registry_cannot_send_its_login_elsewhere():
    """The token realm comes from the registry's answer: off its own domain, or in plain http, nothing is asked."""
    from periskope_scheduler import oci
    asked: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/v2/"):
            return httpx.Response(401, headers={"WWW-Authenticate": f'Bearer realm="{realm}",service="x"'})
        asked.append(str(request.url))
        return httpx.Response(200, json={"token": "t"})
    for realm in ("https://evil.example/token", "http://registry.test/token", "https://10.0.0.12/admin"):
        reg = oci.Registry("registry.test", ("u", "p"), transport=httpx.MockTransport(handle))
        assert asyncio.run(reg.get("team-a/app", "manifests/1")).status_code == 401
    assert asked == []
    realm = "https://auth.registry.test/token"
    asyncio.run(oci.Registry("registry.test", ("u", "p"), transport=httpx.MockTransport(handle)).get("team-a/app", "manifests/1"))
    assert asked and asked[0].startswith("https://auth.registry.test/token")
