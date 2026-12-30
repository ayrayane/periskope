"""Which version fixes a vulnerable package: the package of a purl as OSV names it, a version order shared by the ecosystems, and the
fixed version of the OSV range that holds the version in use (OSV records as Vulnerability-Lookup serves them, GHSA among them)."""
from __future__ import annotations

import re
from collections.abc import Iterable
from functools import cmp_to_key
from typing import Any
from urllib.parse import unquote

# purl type → OSV ecosystem.
ECOSYSTEMS = {"maven": "Maven", "npm": "npm", "pypi": "PyPI", "golang": "Go", "nuget": "NuGet", "gem": "RubyGems", "cargo": "crates.io",
              "composer": "Packagist"}
# Pre-releases sort before the release they lead to.
PRE = {"snapshot": 0, "dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "milestone": 3, "m": 3, "rc": 4, "cr": 4, "c": 4, "pre": 4, "preview": 4}
RELEASE = {"final", "ga", "release", "r"}
# One release built for several platforms (guava 32.0.0-jre and 32.0.0-android, mssql-jdbc 12.2.0.jre8 and .jre11).
FLAVOUR = re.compile(r"(?<=\d)[-.](?:jre\d*|android)$")
# The word some Maven releases end with, which advisories leave out: 5.3.2.Final, 4.3.2.RELEASE.
WORD = re.compile(r"(?<=\d)\.(?:Final|RELEASE|GA)$")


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
    # Go and Composer write v1.6.5 where their advisories write 1.6.5; 32.0.0-jre and 32.0.0-android are one release.
    for tok in re.findall(r"\d+|[a-z]+", FLAVOUR.sub("", re.sub(r"^v(?=\d)", "", version.lower())).split("+", 1)[0]):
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


def highest(versions: Iterable[str]) -> str | None:
    return max(versions, key=cmp_to_key(lambda a, b: -1 if below(a, b) else 1 if below(b, a) else 0), default=None)


def major(current: str | None, target: str | None) -> bool:
    """The update crosses a major version (1.x → 2.x): it may break the API, so it is planned with tests, not merged blind."""
    a, b = (re.match(r"v?(\d+)", v or "") for v in (current, target))
    return bool(a and b and int(b[1]) > int(a[1]))


def written_as(current: str, version: str) -> str:
    """A fixed version as the project writes its own: with its « v » (Go), in the build it uses (-jre, not -android), with the word its
    releases end with (5.3.38.Final) as long as the line is the same: a later one may have dropped it (Spring 5.3)."""
    if (mine := FLAVOUR.search(current)) and FLAVOUR.search(version):
        version = FLAVOUR.sub(mine[0], version)
    if (word := WORD.search(current)) and re.fullmatch(r"[\d.]+", version) and current.split(".")[:2] == version.split(".")[:2]:
        version += word[0]
    return f"v{version}" if re.match(r"v\d", current) and version[:1].isdigit() else version


def fixed_in(affected: list[dict[str, Any]], ecosystem: str, name: str, version: str) -> tuple[str, str | None]:
    """("fixed", v): v is the first version without the flaw on the line in use, else the next one the record says is fixed;
    ("no_fix", None): the version is affected and no fix exists yet; ("unknown", None): it is affected, and the record only says where
    the flaw ends, not which version fixes it; ("clear", None): the record does not cover this package or this version."""
    name = normal(ecosystem, name)
    covered = endless = False
    above: list[str] = []
    for entry in affected or []:
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or normal(ecosystem, pkg.get("name") or "") != name:
            continue
        for rng in entry.get("ranges") or []:
            if rng.get("type") == "GIT":
                continue
            start = None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    start = ev["introduced"]
                elif start is not None and ("fixed" in ev or "last_affected" in ev):
                    begun = start == "0" or not below(version, start)
                    if "fixed" in ev and below(version, ev["fixed"]):
                        if begun:
                            return "fixed", written_as(version, ev["fixed"])
                        above.append(ev["fixed"])
                    elif "last_affected" in ev and begun and not below(ev["last_affected"], version):
                        covered = True
                    start = None
            if start is not None and (start == "0" or not below(version, start)):
                covered = endless = True
        covered = covered or version in (entry.get("versions") or [])
    if covered and above:
        # Affected up to a version, and fixed on a later line: the nearest of them.
        return "fixed", written_as(version, min(above, key=order))
    return ("no_fix" if endless else "unknown" if covered else "clear"), None


def climb(records: list[list[dict]], ecosystem: str, name: str, version: str) -> str | None:
    """The first version none of these advisories still has a fix for: a fix that opens on another line of the same flaw, or of the
    next one (spring-web 6.0.0), is climbed again."""
    target = None
    while (up := highest(v for r in records for _, v in [fixed_in(r, ecosystem, name, target or version)] if v)) and (not target or below(target, up)):
        target = up
    return target


def update(records: list[list[dict]], ecosystem: str, name: str, version: str) -> tuple[str | None, str | None]:
    """(the update to make now, the one to plan): the version that fixes all that can be without leaving the major version and, when that
    leaves some, the one that fixes them all; (that one, None) when nothing is fixed on the major version in use."""
    every = climb(records, ecosystem, name, version)
    near = climb([r for r in records if not major(version, fixed_in(r, ecosystem, name, version)[1])], ecosystem, name, version)
    if near and near != every and not major(version, near):
        return near, every
    return every, None
