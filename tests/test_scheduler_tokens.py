import base64
import json

import httpx
import pytest
from periskope_scheduler import tokens

LOGIN = base64.b64encode(b"robot$periskope:secret").decode()


@pytest.fixture
def sources(tmp_path, monkeypatch):
    for name, key, value in (("periskope-dtrack", "apiKey", "dt-key"), ("periskope-argocd", "token", "argo-token")):
        (tmp_path / name).mkdir()
        (tmp_path / name / key).write_text(value)
    (tmp_path / "periskope-registries").mkdir()
    (tmp_path / "periskope-registries" / ".dockerconfigjson").write_text(json.dumps({"auths": {"harbor.test": {"auth": LOGIN}}}))
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    (tmp_path / "instances.json").write_text('[{"slug": "gl", "name": "GitLab", "url": "https://gitlab.test"}]')
    monkeypatch.setenv("PERISKOPE_INSTANCES_FILE", str(tmp_path / "instances.json"))
    monkeypatch.setenv("PERISKOPE_DT_INSTANCE", "gl")
    monkeypatch.setenv("PERISKOPE_DT_URL", "https://dt.test")
    monkeypatch.setenv("PERISKOPE_ARGOCD_URL", "https://argo.test")
    monkeypatch.setenv("PERISKOPE_HARBOR_HOSTS", "harbor.test,other.test")
    monkeypatch.setenv("PERISKOPE_NEXUS_URL", "https://nexus.test/nexus")
    return tmp_path


async def test_each_source_is_tried_with_its_own_key(sources):
    seen = []

    def answer(r: httpx.Request) -> httpx.Response:
        seen.append((r.url.host, r.headers.get("X-Api-Key"), r.headers.get("Authorization")))
        if r.url.host == "dt.test":
            return httpx.Response(401)
        if r.url.host == "argo.test":
            return httpx.Response(200, json={"loggedIn": True})
        return httpx.Response(200, json=[])

    found = {(x["source"], x["host"]): x["state"] for x in await tokens.check(httpx.MockTransport(answer))}
    # A refused DT key, an accepted Argo CD token, a Harbor login accepted, and two registries without a login: anonymous proves nothing.
    assert found == {("dependency-track", "dt.test"): "refused", ("argocd", "argo.test"): "ok", ("harbor", "harbor.test"): "ok",
                     ("harbor", "other.test"): "missing", ("nexus", "nexus.test"): "missing"}
    assert ("dt.test", "dt-key", None) in seen and ("argo.test", None, "Bearer argo-token") in seen
    assert ("harbor.test", None, f"Basic {LOGIN}") in seen and all(host != "other.test" for host, *_ in seen)


async def test_a_signed_out_session_a_missing_key_and_a_source_down(sources):
    (sources / "periskope-dtrack" / "apiKey").unlink()

    def answer(r: httpx.Request) -> httpx.Response:
        if r.url.host == "harbor.test":
            raise httpx.ConnectError("down")
        return httpx.Response(200, json={"loggedIn": False})

    found = {x["source"] + ":" + x["host"]: x["state"] for x in await tokens.check(httpx.MockTransport(answer))}
    assert found["dependency-track:dt.test"] == "missing" and found["argocd:argo.test"] == "refused" and found["harbor:harbor.test"] == "unknown"


async def test_each_workspace_with_its_own_dependency_track_harbor_and_nexus(sources):
    """A second workspace names its own services; the first keeps the global ones."""
    (sources / "dtrack-gl-2").mkdir()
    (sources / "dtrack-gl-2" / "apiKey").write_text("dt-key-2")
    (sources / "instances.json").write_text(json.dumps([
        {"slug": "gl", "name": "GitLab", "url": "https://gitlab.test"},
        {"slug": "gl-2", "name": "GitLab 2", "url": "https://gitlab-2.test", "dt_url": "https://dt-2.test/", "harbor_hosts": ["harbor-2.test"],
         "nexus_url": "https://nexus-2.test", "nexus_repositories": ["releases"]}]))
    seen = []

    def answer(r: httpx.Request) -> httpx.Response:
        seen.append((r.url.host, r.headers.get("X-Api-Key")))
        return httpx.Response(200, json={"loggedIn": True} if r.url.host == "argo.test" else [])

    checked = await tokens.check(httpx.MockTransport(answer))
    # Each key names the workspaces it serves, so the administration shows each workspace with its own services; Argo CD serves the tenant.
    found = {(x["source"], x["host"]): x["workspaces"] for x in checked}
    assert found == {("dependency-track", "dt.test"): ["gl"], ("dependency-track", "dt-2.test"): ["gl-2"], ("argocd", "argo.test"): [],
                     ("harbor", "harbor.test"): ["gl"], ("harbor", "other.test"): ["gl"], ("harbor", "harbor-2.test"): ["gl-2"],
                     ("nexus", "nexus.test"): ["gl"], ("nexus", "nexus-2.test"): ["gl-2"]}
    assert ("dt-2.test", "dt-key-2") in seen and ("dt.test", "dt-key") in seen
    # What to renew names each Dependency-Track's own Secret; its content never leaves the scheduler.
    assert {x["host"]: x["secret"] for x in checked if x["source"] == "dependency-track"} == {"dt.test": "periskope-dtrack", "dt-2.test": "dtrack-gl-2"}
    assert "dt-key" not in json.dumps(checked)


async def test_nothing_configured_nothing_listed(monkeypatch, tmp_path):
    for k in ("DT_URL", "ARGOCD_URL", "HARBOR_HOSTS", "NEXUS_URL"):
        monkeypatch.setenv(f"PERISKOPE_{k}", "")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    (tmp_path / "instances.json").write_text('[{"slug": "gl", "name": "GitLab", "url": "https://gitlab.test"}]')
    monkeypatch.setenv("PERISKOPE_INSTANCES_FILE", str(tmp_path / "instances.json"))
    assert await tokens.check() == []
