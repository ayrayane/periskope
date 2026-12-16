"""Runtime settings: PERISKOPE_* variables and the workspace registry the chart renders into a ConfigMap. A workspace (an
« instance » in the code, the database and the URLs) is one GitLab with its own SonarQube, Dependency-Track, Harbor and Nexus; the
tenant is every workspace of the registry."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class Instance(BaseModel):
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,40}$")
    name: str
    url: str
    rate_per_min: int = 600
    sonar_url: str | None = None
    # How this SonarQube names a project: "path", group/sub/project → group_sub_project (the GitLab integration's default), or
    # "name", the repository name alone. A project's key set by hand in Periskope wins over both.
    sonar_key: Literal["path", "name"] = "path"
    # CE instances lack Ultimate fields; the checks that need them say unknown.
    enterprise: bool = True
    tracked_namespaces: list[str] = []
    excluded_namespaces: list[str] = []
    # Space out dormant projects instead of re-analysing every project every night (an instance short on quota).
    space_dormant: bool = False
    # Private CA bundle to trust, or None for the system store.
    ca_file: str | None = None
    # « Corriger dans GitLab »: needs a GitLab OAuth application for this instance (Secret gitlab-oauth-<slug>).
    fixes: bool = False
    # The workspace's own Dependency-Track (API key in the Secret dt_key_secret, key apiKey), Harbor hosts and Nexus. Left empty,
    # the global ones apply: see dtrack_of and stores.
    dt_url: str | None = None
    dt_key_secret: str | None = None
    harbor_hosts: list[str] = []
    nexus_url: str | None = None
    nexus_repositories: list[str] = []


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(f"PERISKOPE_{name}", default)
    if value is None:
        raise RuntimeError(f"PERISKOPE_{name} is required")
    return value


def instances() -> dict[str, Instance]:
    path = Path(env("INSTANCES_FILE", "/etc/periskope/instances.json"))
    return {i.slug: i for i in (Instance(**x) for x in json.loads(path.read_text()))}


def dtrack_of(i: Instance) -> tuple[str, str] | None:
    """(URL, Secret name) of the workspace's Dependency-Track. The global one (PERISKOPE_DT_URL) belongs to PERISKOPE_DT_INSTANCE."""
    if i.dt_url:
        return i.dt_url.rstrip("/"), i.dt_key_secret or f"dtrack-{i.slug}"
    if env("DT_URL", "") and i.slug == env("DT_INSTANCE", ""):
        return env("DT_URL").rstrip("/"), "periskope-dtrack"
    return None


def harbor_hosts(i: Instance) -> list[str]:
    return i.harbor_hosts or [h.strip() for h in env("HARBOR_HOSTS", "").split(",") if h.strip()]


def nexus_of(i: Instance) -> tuple[str, list[str]]:
    """(URL, Maven hosted repositories of releases) of the workspace's Nexus, else the global one; ("", []) without Nexus."""
    if i.nexus_url:
        return i.nexus_url.rstrip("/"), i.nexus_repositories
    return env("NEXUS_URL", "").rstrip("/"), [r.strip() for r in env("NEXUS_REPOSITORIES", "").split(",") if r.strip()]


def stores(i: Instance) -> frozenset[str]:
    """The hosts of the workspace's Harbor and Nexus: where its dependencies and images may come from by construction."""
    nexus = nexus_of(i)[0].split("://", 1)[-1].split("/", 1)[0]
    return frozenset(h.lower() for h in [*harbor_hosts(i), nexus] if h)


def secret(name: str) -> Path:
    """A mounted secret file: <SECRETS_DIR>/<secret name>/<key>, e.g. gitlab-token-gl-prod/token."""
    return Path(env("SECRETS_DIR", "/var/run/secrets/periskope")) / name


def queue(instance: str) -> str:
    """The ARQ queue of an instance's collectors."""
    return f"collect:{instance}"
