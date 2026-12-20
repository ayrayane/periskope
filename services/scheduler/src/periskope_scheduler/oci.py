"""OCI registries, read only, and the cosign signature of an image digest verified by Periskope itself: the signature stored next to
the image (tag sha256-<digest>.sig, cosign's classic layout) is checked against the organisation's public keys. Not « a job signed
something »: the digest that runs carries a valid signature from one of our keys.

shortcut: cosign's classic layout only (`cosign sign --key`, or cosign 3 with --new-bundle-format=false); the OCI 1.1 referrers bundle
is not read yet, add it when the signing pipeline moves to it."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

MANIFESTS = ("application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json,"
             " application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json")
SIGNATURE = "dev.cosignproject.cosign/signature"
SOURCE = "org.opencontainers.image.source"
API_HOSTS = {"docker.io": "registry-1.docker.io", "index.docker.io": "registry-1.docker.io"}


@dataclass(frozen=True)
class Ref:
    host: str
    repo: str
    tag: str | None
    digest: str | None

    @property
    def image(self) -> str:
        return f"{self.host}/{self.repo}"


def parse(ref: str) -> Ref | None:
    """registry[:port]/path[:tag][@sha256:…], with its registry named (internal registries always are); None for a Docker Hub short name."""
    rest, _, digest = ref.strip().partition("@")
    host, _, path = rest.partition("/")
    if not path or not ("." in host or ":" in host or host == "localhost"):
        return None
    head, _, last = path.rpartition("/")
    name, _, tag = last.partition(":")
    return Ref(host, f"{head}/{name}" if head else name, tag or None, digest or None)


def keys(folder: Path) -> dict[str, Any]:
    """The organisation's cosign public keys (PEM), by file name: the key id shown in the evidence."""
    out: dict[str, Any] = {}
    for f in sorted(folder.glob("*")) if folder.is_dir() else []:
        if f.is_file() and not f.name.startswith(".."):
            try:
                out[f.name] = serialization.load_pem_public_key(f.read_bytes())
            except ValueError:
                continue
    return out


def verify_blob(payload: bytes, signature: bytes, pubkeys: dict[str, Any]) -> str | None:
    """The id of the key whose signature this is over the payload, or None. ECDSA (cosign's default), RSA and Ed25519."""
    for kid, key in pubkeys.items():
        try:
            if isinstance(key, ec.EllipticCurvePublicKey):
                key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
            elif isinstance(key, rsa.RSAPublicKey):
                key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
            elif isinstance(key, ed25519.Ed25519PublicKey):
                key.verify(signature, payload)
            else:
                continue
            return kid
        except InvalidSignature:
            continue
    return None


def credentials(dockerconfig: Path) -> dict[str, tuple[str, str]]:
    """Read-only logins per registry host, from a mounted .dockerconfigjson."""
    if not dockerconfig.is_file():
        return {}
    auths = json.loads(dockerconfig.read_text()).get("auths") or {}
    out = {}
    for host, a in auths.items():
        user, _, password = base64.b64decode(a["auth"]).decode().partition(":") if a.get("auth") else (a.get("username", ""), "", a.get("password", ""))
        out[re.sub(r"^https?://", "", host).rstrip("/")] = (user, password)
    return out


def domain(host: str) -> str:
    """The registrable part of a host, near enough: its last two labels (registry-1.docker.io and auth.docker.io → docker.io)."""
    return ".".join(host.lower().rstrip(".").split(".")[-2:])


class Registry:
    """The Docker Registry v2 API of one host, with its bearer-token flow (GitLab, Harbor, distribution)."""

    def __init__(self, host: str, login: tuple[str, str] | None, *, verify: Any = True, transport: httpx.AsyncBaseTransport | None = None):
        self.host, self.login = host, login
        # Docker Hub's API does not answer on the name images use.
        self.http = httpx.AsyncClient(base_url=f"https://{API_HOSTS.get(host, host)}", timeout=httpx.Timeout(30, connect=10), verify=verify, transport=transport)
        self.tokens: dict[str, str] = {}
        self.sources: dict[Ref, str | None] = {}

    async def get(self, repo: str, path: str, accept: str | None = None) -> httpx.Response:
        headers = {"Accept": accept} if accept else {}
        if repo in self.tokens:
            headers["Authorization"] = f"Bearer {self.tokens[repo]}"
        r = await self.http.get(f"/v2/{repo}/{path}", headers=headers)
        if r.status_code == 401 and repo not in self.tokens and (token := await self.token(repo, r.headers.get("www-authenticate", ""))):
            self.tokens[repo] = token
            return await self.get(repo, path, accept)
        # A registry on object storage (S3) redirects its blobs there; httpx drops the login when the host changes.
        if path.startswith("blobs/") and r.next_request and r.next_request.url.scheme == "https":
            return await self.http.send(r.next_request)
        return r

    async def token(self, repo: str, challenge: str) -> str | None:
        params = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        if not challenge.lower().startswith("bearer") or "realm" not in params:
            return None
        # The realm comes from the registry's answer: only https, and only on the registry's own domain (auth.docker.io for
        # docker.io), so a registry named in a deployed image can neither send the scheduler elsewhere nor collect its login.
        realm = httpx.URL(params["realm"])
        if realm.scheme != "https" or domain(realm.host) != domain(API_HOSTS.get(self.host, self.host).split(":")[0]):
            return None
        r = await self.http.get(realm, params={"service": params.get("service", ""), "scope": f"repository:{repo}:pull"},
                                auth=self.login if self.login else None)
        if r.status_code != 200:
            return None
        body = r.json()
        return body.get("token") or body.get("access_token")

    async def digest(self, ref: Ref) -> str | None:
        """The digest a tag points to now."""
        r = await self.get(ref.repo, f"manifests/{ref.tag or 'latest'}", MANIFESTS)
        return r.headers.get("docker-content-digest") if r.status_code == 200 else None

    async def source(self, ref: Ref) -> str | None:
        """The repository an image says it was built from: an annotation, else the label its build set. Raises when it cannot be read."""
        if ref not in self.sources:
            self.sources[ref] = await self._source(ref.repo, ref.digest or ref.tag or "latest")
        return self.sources[ref]

    async def _source(self, repo: str, reference: str) -> str | None:
        manifest = (await self.get(repo, f"manifests/{reference}", MANIFESTS)).raise_for_status().json()
        if named := (manifest.get("annotations") or {}).get(SOURCE):
            return named
        if platforms := manifest.get("manifests"):
            # One image per platform, all from the same build; « unknown » is an attestation, not an image.
            image = next((m for m in platforms if (m.get("platform") or {}).get("os") != "unknown"), None)
            return await self._source(repo, image["digest"]) if image else None
        config = (await self.get(repo, f"blobs/{manifest['config']['digest']}")).raise_for_status().json()
        return ((config.get("config") or {}).get("Labels") or {}).get(SOURCE)

    async def signature(self, repo: str, digest: str, pubkeys: dict[str, Any]) -> tuple[bool, str | None, str]:
        """Whether the digest carries a cosign signature valid under one of the keys: (verified, key id, why)."""
        r = await self.get(repo, f"manifests/{digest.replace(':', '-')}.sig", MANIFESTS)
        if r.status_code == 404:
            return False, None, "aucune signature cosign à côté de l'image"
        if r.status_code != 200:
            return False, None, f"registre : signature illisible ({r.status_code})"
        layers = r.json().get("layers") or []
        seen = 0
        for layer in layers:
            sig = (layer.get("annotations") or {}).get(SIGNATURE)
            if not sig:
                continue
            seen += 1
            blob = await self.get(repo, f"blobs/{layer['digest']}")
            if blob.status_code != 200 or "sha256:" + hashlib.sha256(blob.content).hexdigest() != layer["digest"]:
                continue
            try:
                signed = json.loads(blob.content)["critical"]["image"]["docker-manifest-digest"]
            except (ValueError, KeyError, TypeError):
                continue
            # A signature of another digest, copied next to this one, proves nothing about it.
            if signed != digest:
                continue
            if kid := verify_blob(blob.content, base64.b64decode(sig), pubkeys):
                return True, kid, f"signature cosign valide (clé {kid})"
        if not seen:
            return False, None, "aucune signature cosign à côté de l'image"
        return False, None, "signature présente mais invalide pour nos clés, ou d'un autre digest"

    async def aclose(self) -> None:
        await self.http.aclose()
