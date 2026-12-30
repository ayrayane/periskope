"""The demo's data that must be the real thing: the checks with their guides (catalog.json) and the updates of its CVEs with their commands
(updates.json), written by the code the API runs. Run it after changing a guide, an action or a command:

    .venv/bin/python ci/demo_data.py            # packages/core/tests/test_fixes.py fails when it was forgotten"""
import json
from pathlib import Path

from periskope_api.dtrack import plan
from periskope_checks import REGISTRY
from periskope_core.catalog import CHECKS, FIXES
from periskope_core.recipes import recipe
from periskope_core.referential import ACTIVITIES
from periskope_core.versions import package

DEMO = Path(__file__).parents[1] / "frontend" / "src" / "demo"
# purl, latest release, then what each advisory says is affected: (introduced, fixed). A Debian package has no range: its image is rebuilt.
UPDATES: list[tuple[str, str | None, dict[str, list[tuple[str, str]]]]] = [
    ("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "2.25.4", {
        "CVE-2021-44228": [("2.13.0", "2.15.0")], "CVE-2021-45046": [("2.13.0", "2.16.0")], "CVE-2021-45105": [("2.13.0", "2.17.0")], "CVE-2021-44832": [("2.13.0", "2.17.1")]}),
    ("pkg:maven/org.springframework/spring-beans@5.3.17", "6.2.9", {"CVE-2022-22965": [("5.3.0", "5.3.18")]}),
    ("pkg:maven/org.springframework/spring-web@5.3.30", "6.2.9", {"CVE-2016-1000027": [("0", "6.0.0")], "CVE-2024-22243": [("5.3.0", "5.3.32"), ("6.0.0", "6.0.17")]}),
    ("pkg:maven/org.apache.commons/commons-text@1.9", "1.14.0", {"CVE-2022-42889": [("1.5", "1.10.0")]}),
    ("pkg:maven/io.netty/netty-codec-http2@4.1.84.Final", "4.1.127.Final", {"CVE-2023-44487": [("0", "4.1.100.Final")]}),
    ("pkg:maven/com.google.guava/guava@31.1-jre", "33.5.0-jre", {"CVE-2020-8908": [("0", "32.0.0-android")]}),
    ("pkg:npm/lodash@4.17.20", "4.17.21", {"CVE-2021-23337": [("0", "4.17.21")]}),
    ("pkg:npm/qs@6.7.0", "6.14.0", {"CVE-2022-24999": [("6.7.0", "6.7.3"), ("6.8.0", "6.8.3"), ("6.9.0", "6.9.7"), ("6.10.0", "6.10.3")]}),
    ("pkg:npm/tough-cookie@4.1.2", "5.1.2", {"CVE-2023-26136": [("0", "4.1.3")]}),
    ("pkg:npm/follow-redirects@1.15.4", "1.15.11", {"CVE-2024-28849": [("0", "1.15.6")]}),
    ("pkg:golang/github.com/opencontainers/runc@v1.1.10", "v1.3.0", {"CVE-2024-21626": [("0", "1.1.12")]}),
    ("pkg:deb/debian/liblzma5@5.6.1-1?arch=amd64&distro=debian-13", None, {"CVE-2024-3094": []}),
    ("pkg:deb/debian/libwebp7@1.2.4-0.2?arch=amd64&distro=debian-12", None, {"CVE-2023-4863": []}),
]


def updates() -> list[dict]:
    out = []
    for purl, latest, advisories in UPDATES:
        name, version = purl.split("?")[0].rsplit("@", 1)
        pkg = package(purl)
        component = pkg[1] if pkg else name.rsplit("/", 1)[-1]
        w = answer(purl, component, version, advisories)
        # `asked`: the answer about one CVE, when the update above leaves it.
        out.append({"component": component, "version": version, "latest": latest, **w,
                    "asked": {k["key"]: answer(purl, component, version, advisories, k["key"]) for k in w["keys"] if w["target"] and not k["gone"]}})
    return out


def answer(purl: str, component: str, version: str, advisories: dict[str, list[tuple[str, str]]], key: str | None = None) -> dict:
    pkg = package(purl)
    osv = {k: [{"package": {"ecosystem": pkg[0], "name": pkg[1]}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": a}, {"fixed": b}]}]} for a, b in r]
           for k, r in advisories.items() if pkg}
    w = plan(osv, purl, version, [{"key": k, "severity": "unknown", "exploited": False, "ghsa": [k]} for k in advisories], key)
    return {**{f: w[f] for f in ("target", "beyond", "major")}, "keys": [{f: k[f] for f in ("key", "fix", "fixed_in", "gone")} for k in w["keys"]],
            "recipe": recipe(purl, component, version, w["target"], [k["key"] for k in w["keys"] if k["gone"] or not w["target"]])}


def catalog() -> dict:
    return {"checks": [{**c._asdict(), "fix": FIXES[c.id], "action": REGISTRY[c.id].action} for c in CHECKS],
            "activities": [a.model_dump() for a in ACTIVITIES.values()]}


def text(data) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")) + "\n"


if __name__ == "__main__":
    (DEMO / "catalog.json").write_text(text(catalog()))
    (DEMO / "updates.json").write_text(text(updates()))
