"""A token is judged by its source's answer, not by its Secret: accepted, refused, or not checked when the source is down."""
import asyncio

import httpx
import pytest
from periskope_clients import gitlab as gitlab_module
from periskope_clients.gitlab import GitLab
from periskope_clients.sonar import SonarQube


@pytest.fixture
def token(tmp_path):
    path = tmp_path / "token"
    path.write_text("glpat-secret\n")
    return path


def state(client):
    async def run():
        try:
            return await client.token_state()
        finally:
            await client.aclose()
    return asyncio.run(run())


@pytest.mark.parametrize(("status", "expected"), [(200, "ok"), (401, "refused"), (403, "refused"), (502, "unknown")])
def test_gitlab_token_state(token, monkeypatch, status, expected):
    async def no_wait(_):
        return None
    monkeypatch.setattr(gitlab_module.asyncio, "sleep", no_wait)
    seen = []

    def answer(request):
        seen.append(request)
        return httpx.Response(status, json={"id": 1} if status == 200 else {"message": "nope"})
    assert state(GitLab("https://gitlab.test", token, transport=httpx.MockTransport(answer))) == expected
    assert {r.url.path for r in seen} == {"/api/v4/user"}
    # The token is sent to GitLab, and to GitLab only: never part of what token_state returns.
    assert seen[0].headers["Authorization"] == "Bearer glpat-secret" and "glpat" not in expected


@pytest.mark.parametrize(("response", "expected"), [
    (httpx.Response(200, json={"valid": True}), "ok"),
    (httpx.Response(200, json={"valid": False}), "refused"),   # SonarQube's answer to an unknown token
    (httpx.Response(401), "refused"),
    (httpx.Response(503), "unknown"),
])
def test_sonar_token_state(token, response, expected):
    client = SonarQube("https://sonar.test", token, transport=httpx.MockTransport(lambda request: response))
    assert state(client) == expected
