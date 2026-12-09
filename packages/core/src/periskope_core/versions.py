"""Which version fixes a vulnerable package: the package of a purl as OSV names it, a version order shared by the ecosystems, and the
fixed version of the OSV range that holds the version in use (OSV records as Vulnerability-Lookup serves them, GHSA among them)."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import unquote

# purl type → OSV ecosystem.
ECOSYSTEMS = {"maven": "Maven", "npm": "npm", "pypi": "PyPI", "golang": "Go", "nuget": "NuGet", "gem": "RubyGems", "cargo": "crates.io",
              "composer": "Packagist"}
# Pre-releases sort before the release they lead to.
PRE = {"snapshot": 0, "dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4, "c": 4, "pre": 4, "preview": 4}
RELEASE = {"final", "ga", "release", "r"}


def package(purl: str | None) -> tuple[str, str] | None:
    """(OSV ecosystem, package name) of a purl such as pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1."""
    m = re.match(r"pkg:([a-z]+)/([^@?#]+)", purl or "")
    if not m or m[1] not in ECOSYSTEMS:
        return None
    path = unquote(m[2])
    if m[1] == "maven":
        return "Maven", path.replace("/", ":", 1) if "/" in path else path
    if m[1] == "pypi":
        return "PyPI", normal("PyPI", path)
    return ECOSYSTEMS[m[1]], path


def normal(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def order(version: str) -> tuple:
    """A sort key: numbers by value, a pre-release below its release, a release word (Final, GA) like nothing.
    shortcut: one order for every ecosystem, not Maven's, PEP 440's or semver's exact rules; good for the usual x.y.z[-qualifier]."""
    parts = []
    for tok in re.findall(r"\d+|[a-z]+", version.lower().split("+", 1)[0]):
        if tok.isdigit():
            parts.append((1, int(tok), ""))
        elif tok in PRE:
            parts.append((-1, PRE[tok], ""))
        elif tok in RELEASE:
            parts.append((0, 0, ""))
        else:
            parts.append((0, 1, tok))
    # A trailing release marker says nothing: 2.0 == 2.0.Final.
    while parts and parts[-1] == (0, 0, ""):
        parts.pop()
    return tuple(parts)


def below(a: str, b: str) -> bool:
    """a < b, missing parts counting as zero: 2.0 == 2.0.0, and 2.0-beta9 < 2.0."""
    x, y = order(a), order(b)
    n = max(len(x), len(y))
    return x + ((1, 0, ""),) * (n - len(x)) < y + ((1, 0, ""),) * (n - len(y))


def fixed_in(affected: list[dict[str, Any]], ecosystem: str, name: str, version: str) -> tuple[str, str | None]:
    """("fixed", v): v is the first version without the flaw on the line in use; ("no_fix", None): the version is affected and no
    fix exists yet; ("unknown", None): the record does not cover this package or this version."""
    name = normal(ecosystem, name)
    for entry in affected or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or normal(ecosystem, pkg.get("name") or "") != name:
            continue
        for rng in entry.get("ranges") or []:
            if rng.get("type") == "GIT":
                continue
            start, hit = None, None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    start = ev["introduced"]
                elif start is not None and ("fixed" in ev or "last_affected" in ev):
                    end = ev.get("fixed") or ev["last_affected"]
                    inside = (start == "0" or not below(version, start)) and (below(version, end) if "fixed" in ev else not below(end, version))
                    if inside:
                        hit = ("fixed", ev["fixed"]) if "fixed" in ev else ("no_fix", None)
                    start = None
            if start is not None and (start == "0" or not below(version, start)):
                hit = ("no_fix", None)
            if hit:
                return hit
        if version in (entry.get("versions") or []):
            return "no_fix", None
    return "unknown", None
