"""How a developer updates a vulnerable dependency, by hand, from its package manager: what brings it, the change when the project declares
it and when another dependency brings it, then the merge request. Commands checked against each tool's documentation (December 2026).

Names and versions come from SBOMs and end in someone's terminal: anything outside the characters a package needs gives no command at all."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

SAFE = re.compile(r"[A-Za-z0-9@][A-Za-z0-9@._/+~:-]*")
DECLARED, BROUGHT = "Vous la déclarez", "Une autre dépendance l'apporte"
SHELL = "Terminal"


def _case(when: str, file: str, code: str, then: str | None = None) -> dict[str, str]:
    return {"when": when, "file": file, "code": code, **({"then": then} if then else {})}


def _tool(tool: str, hint: str, who: str | None, *cases: dict) -> dict[str, Any]:
    return {"tool": tool, "hint": hint, "who": who, "cases": list(cases)}


def _npm(n: str, v: str, _: str) -> list[dict]:
    resolutions = f'"resolutions": {{\n  "{n}": "{v}"\n}}'
    return [
        _tool("npm", "package-lock.json", f"npm ls {n} --package-lock-only", _case(DECLARED, SHELL, f"npm install {n}@{v}"),
              _case(BROUGHT, SHELL, f'npm pkg set "overrides[{n}]={v}"\nnpm install')),
        _tool("pnpm", "pnpm-lock.yaml", f"pnpm why {n}", _case(DECLARED, SHELL, f"pnpm update {n}@{v}"),
              _case(BROUGHT, "pnpm-workspace.yaml", f'overrides:\n  "{n}": "{v}"', "pnpm install")),
        _tool("Yarn 4", "yarn.lock", f"yarn why {n} --recursive", _case(DECLARED, SHELL, f"yarn up {n}@{v}"),
              _case(BROUGHT, "package.json", resolutions, "yarn install")),
        _tool("Yarn 1", "yarn.lock, « v1 » en tête", f"yarn why {n}", _case(DECLARED, SHELL, f"yarn upgrade {n}@{v}"),
              _case(BROUGHT, "package.json", resolutions, "yarn install"))]


def _maven(n: str, v: str, _: str) -> list[dict]:
    group, _, artifact = n.rpartition(":")
    return [
        _tool("Maven", "pom.xml", f"mvn dependency:tree -Dincludes={n} -Dverbose",
              _case(DECLARED, SHELL, f"mvn versions:use-dep-version -Dincludes={n} -DdepVersion={v} -DprocessProperties=true -DgenerateBackupPoms=false"),
              _case(BROUGHT, "pom.xml", f"<dependencyManagement>\n  <dependencies>\n    <dependency>\n      <groupId>{group}</groupId>\n"
                    f"      <artifactId>{artifact}</artifactId>\n      <version>{v}</version>\n    </dependency>\n  </dependencies>\n</dependencyManagement>")),
        _tool("Gradle", "build.gradle", f"./gradlew dependencyInsight --dependency {n} --configuration runtimeClasspath",
              _case(DECLARED, "build.gradle ou build.gradle.kts", f'implementation("{n}:{v}")'),
              _case(BROUGHT, "build.gradle ou build.gradle.kts", f'dependencies {{\n  constraints {{\n    implementation("{n}:{v}")\n  }}\n}}'))]


def _pypi(n: str, v: str, _: str) -> list[dict]:
    install = "python -m pip install -r requirements.txt"
    return [
        _tool("pip", "requirements.txt", f"python -m pip show {n}", _case(DECLARED, "requirements.txt", f"{n}=={v}", install),
              _case(BROUGHT, "requirements.txt", f"{n}>={v}", install)),
        _tool("uv", "uv.lock", f"uv tree --invert --package {n}", _case(DECLARED, SHELL, f'uv add "{n}=={v}"'),
              _case(BROUGHT, SHELL, f'uv lock --upgrade-package "{n}=={v}"')),
        _tool("Poetry", "poetry.lock", f"poetry show {n}", _case(DECLARED, SHELL, f'poetry add "{n}=={v}"'),
              _case(BROUGHT, SHELL, f"poetry update {n} --lock"))]


def _go(n: str, v: str, _: str) -> list[dict]:
    v = v if v.startswith("v") else f"v{v}"
    if n == "stdlib":
        # Go itself: its version is in go.mod and in the image that builds.
        return [_tool("Go", "go.mod", None, _case("Go lui-même est à mettre à jour", SHELL, f"go get go@{v[1:]}"), _case("Et l'image qui construit", "Dockerfile", f"FROM golang:{v[1:]}"))]
    return [_tool("Go", "go.mod", f"go mod why -m {n}", _case("Déclarée ou non", SHELL, f"go get {n}@{v}\ngo mod tidy"))]


def _nuget(n: str, v: str, _: str) -> list[dict]:
    return [_tool("NuGet", "*.csproj", f"dotnet nuget why {n}", _case("Déclarée ou non : la référence directe l'emporte", SHELL, f"dotnet add package {n} --version {v}"))]


def _gem(n: str, v: str, _: str) -> list[dict]:
    return [_tool("Bundler", "Gemfile.lock", f'gem dependency "^{n}$" --reverse-dependencies', _case(DECLARED, "Gemfile", f'gem "{n}", "{v}"', "bundle install"),
                  _case(BROUGHT, SHELL, f"bundle update {n} --conservative"))]


def _cargo(n: str, v: str, current: str) -> list[dict]:
    return [_tool("Cargo", "Cargo.lock", f"cargo tree --invert {n}@{current} --workspace --target all", _case("Déclarée ou non", SHELL, f"cargo update {n}@{current} --precise {v}"))]


def _composer(n: str, v: str, _: str) -> list[dict]:
    return [_tool("Composer", "composer.lock", f"composer why {n} --tree --locked", _case(DECLARED, SHELL, f"composer require {n}:{v}"),
                  _case(BROUGHT, SHELL, f"composer update {n}:{v}"))]


TOOLS = {"npm": _npm, "maven": _maven, "pypi": _pypi, "golang": _go, "nuget": _nuget, "gem": _gem, "cargo": _cargo, "composer": _composer}
# A system package comes from the image: rebuilt on a fresh base first, upgraded alone when the base does not have the fix yet.
IMAGE = {"deb": "RUN apt-get update && apt-get install -y --only-upgrade {n} && rm -rf /var/lib/apt/lists/*",
         "apk": "RUN apk upgrade --no-cache {n}", "rpm": "RUN dnf upgrade -y {n} && dnf clean all"}


def recipe(purl: str | None, component: str, current: str | None, target: str | None, keys: list[str]) -> dict[str, Any] | None:
    """The commands of one update, for each tool that may hold it (the purl names the registry, not the tool); None when the fix is not
    known or when a name is not one a command may carry."""
    m = re.match(r"pkg:([a-z]+)/([^@?#]+)", purl or "")
    if not m or not keys:
        return None
    kind, name = m[1], unquote(m[2])
    short = re.search(r"[^/]*(?:/v\d+)?$", name)[0]  # of a Go path, github.com/acme/tool/v2: tool/v2
    if kind in IMAGE:
        tools, moved = [_tool("Image de conteneur", "Dockerfile", None,
                              _case("D'abord, reconstruire sur une base à jour (FROM épinglé par @sha256 : changez son empreinte)", SHELL, "docker build --pull --no-cache ."),
                              _case("La CVE est encore là ? La base n'a pas le correctif : mettez le paquet à jour", "Dockerfile", IMAGE[kind].format(n=short)))], short
    elif kind in TOOLS and target:
        if kind == "maven":
            name = name.replace("/", ":", 1)
        elif kind == "golang" and component.lower() == name.lower():
            name = component  # a purl is in lower case, a Go path is not: github.com/Azure/…
        tools, moved = TOOLS[kind](name, target, current or ""), f"{short} {current} vers {target}"
    else:
        return None
    if not all(SAFE.fullmatch(x) for x in (name, short, current or "0", target or "0", *keys)):
        return None
    title = f"Corrige {keys[0]}{f' et {len(keys) - 1} autres' if len(keys) > 2 else f' et {keys[1]}' if len(keys) == 2 else ''} : {moved}"
    branch = re.sub(r"[^A-Za-z0-9.]+", "-", f"{short}-{target or 'image'}").strip("-.")
    return {"tools": tools, "merge_request": f'git switch -c correctif/{branch}\ngit commit -am "{title}"\ngit push -u origin HEAD -o merge_request.create'
            f' -o merge_request.title="{title}" -o merge_request.description="Corrige {", ".join(keys)}"'}
