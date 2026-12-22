import json

import httpx
import pytest
from periskope_scheduler import tokens


@pytest.fixture
def sources(tmp_path, monkeypatch):
    (tmp_path / "periskope-dtrack").mkdir()
    (tmp_path / "periskope-dtrack" / "apiKey").write_text("dt-key")
    monkeypatch.setenv("PERISKOPE_SECRETS_DIR", str(tmp_path))
    (tmp_path / "instances.json").write_text('[{"slug": "gl", "name": "GitLab", "url": "https://gitlab.test"}]')
    monkeypatch.setenv("PERISKOPE_INSTANCES_FILE", str(tmp_path / "instances.json"))
    monkeypatch.setenv("PERISKOPE_DT_INSTANCE", "gl")
    monkeypatch.setenv("PERISKOPE_DT_URL", "https://dt.test")
    return tmp_path


def down(r: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("down")


@pytest.mark.parametrize("answer, state", [(lambda r: httpx.Response(200, json=[]), "ok"), (lambda r: httpx.Response(401), "refused"),
                                           (lambda r: httpx.Response(502), "unknown"), (down, "unknown")])
async def test_the_key_as_dependency_track_answers_it(sources, answer, state):
    [found] = await tokens.check(httpx.MockTransport(answer))
    assert (found["source"], found["host"], found["state"]) == ("dependency-track", "dt.test", state)


async def test_a_missing_key_is_said_missing(sources):
    (sources / "periskope-dtrack" / "apiKey").unlink()
    assert [x["state"] for x in await tokens.check(httpx.MockTransport(down))] == ["missing"]


async def test_each_workspace_with_its_own_dependency_track(sources):
    """A second workspace names its own; the first keeps the global one. Harbor and Nexus are addresses, never called."""
    (sources / "dtrack-gl-2").mkdir()
    (sources / "dtrack-gl-2" / "apiKey").write_text("dt-key-2")
    (sources / "instances.json").write_text(json.dumps([
        {"slug": "gl", "name": "GitLab", "url": "https://gitlab.test"},
        {"slug": "gl-2", "name": "GitLab 2", "url": "https://gitlab-2.test", "dt_url": "https://dt-2.test/", "harbor_hosts": ["harbor-2.test"],
         "nexus_url": "https://nexus-2.test"}]))
    seen = []

    def answer(r: httpx.Request) -> httpx.Response:
        seen.append((r.url.host, r.headers.get("X-Api-Key")))
        return httpx.Response(200, json=[])

    checked = await tokens.check(httpx.MockTransport(answer))
    assert {x["host"]: x["workspaces"] for x in checked} == {"dt.test": ["gl"], "dt-2.test": ["gl-2"]}
    assert sorted(seen) == [("dt-2.test", "dt-key-2"), ("dt.test", "dt-key")]
    # What to renew names each Dependency-Track's own Secret; its content never leaves the scheduler.
    assert {x["host"]: x["secret"] for x in checked} == {"dt.test": "periskope-dtrack", "dt-2.test": "dtrack-gl-2"}
    assert "dt-key" not in json.dumps(checked)


async def test_nothing_configured_nothing_listed(sources, monkeypatch):
    monkeypatch.setenv("PERISKOPE_DT_URL", "")
    assert await tokens.check() == []
