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


async def test_nothing_configured_nothing_listed(monkeypatch, tmp_path):
    for k in ("DT_URL", "ARGOCD_URL", "HARBOR_HOSTS", "NEXUS_URL"):
        monkeypatch.setenv(f"PERISKOPE_{k}", "")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    assert await tokens.check() == []
