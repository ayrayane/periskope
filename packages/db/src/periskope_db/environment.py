"""Environment profiles: each open finding with a CVSS vector scored in its project's environment (CVSS environmental metrics, FIRST's
formula through the `cvss` library). A project takes its own profile, else its nearest group's, else the prudent default."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

import asyncpg
from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

from periskope_db.vulns import applies

REQUIREMENT = {"sensitive": "H", "internal": "M", "public": "L", "high": "H", "medium": "M", "low": "L"}
SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "none": "info"}


@dataclass(frozen=True)
class Profile:
    id: int
    name: str
    exposure: str
    sso: bool
    data: str
    criticality: str
    is_default: bool = False


@dataclass(frozen=True)
class Scored:
    vector: str
    effective: str
    base: float
    env: float
    severity: str


def _metrics(vector: str) -> tuple[str, dict[str, str]]:
    """The version prefix and base metrics of a vector, written « CVSS:3.1/AV:N/… », « (AV:N/…) » or bare."""
    raw = vector.strip().strip("()")
    head, _, rest = raw.partition("/") if raw.startswith("CVSS:") else ("CVSS:3.1", "", raw)
    return head, dict(p.split(":", 1) for p in rest.split("/") if ":" in p)


def _parse(text: str):
    return CVSS4(text) if text.startswith("CVSS:4") else CVSS3(text)


@lru_cache(maxsize=4096)
def base_score(vector: str) -> float | None:
    """The base score of a vector, or None when it does not parse (CVSS 2, a broken string)."""
    try:
        head, m = _metrics(vector)
        if head not in ("CVSS:3.0", "CVSS:3.1", "CVSS:4.0"):
            return None
        c = _parse(head + "/" + "/".join(f"{k}:{v}" for k, v in m.items()))
        return float(c.base_score if isinstance(c, CVSS4) else c.scores()[0])
    except (CVSSError, ValueError, KeyError):
        return None


@lru_cache(maxsize=16384)
def score(vector: str, profile: Profile) -> Scored | None:
    """The vector in the profile's environment. Internal network: attackable from an adjacent network at most; isolated: locally at most;
    behind SSO: some privilege needed; confidentiality requirement from the data, integrity and availability from the criticality."""
    try:
        head, m = _metrics(vector)
        if head not in ("CVSS:3.0", "CVSS:3.1", "CVSS:4.0") or "AV" not in m or "PR" not in m:
            return None
        modified: dict[str, str] = {}
        if profile.exposure == "internal" and m["AV"] == "N":
            modified["MAV"] = "A"
        elif profile.exposure == "isolated" and m["AV"] in ("N", "A"):
            modified["MAV"] = "L"
        if profile.sso and m["PR"] == "N":
            modified["MPR"] = "L"
        req = REQUIREMENT[profile.criticality]
        env = {k: v for k, v in m.items() if k not in ("CR", "IR", "AR") and not k.startswith("M")} | {
            "CR": REQUIREMENT[profile.data], "IR": req, "AR": req} | modified
        text = head + "/" + "/".join(f"{k}:{v}" for k, v in env.items())
        c = _parse(text)
        if isinstance(c, CVSS4):
            value, severity = float(c.base_score), str(c.severity).lower()
        else:
            value, severity = float(c.scores()[2]), str(c.severities()[2]).lower()
        effective = head + "/" + "/".join(f"{k}:{modified.get('M' + k, v)}" for k, v in m.items())
        base = base_score(vector)
        return Scored(text, effective, base if base is not None else value, value, SEVERITY.get(severity, "unknown"))
    except (CVSSError, ValueError, KeyError):
        return None


def resolve(project: tuple[str, str, str], assignments: dict[tuple[str, str], int], default: int) -> int:
    """The profile of (instance, path, namespace path): the project's own, else the nearest group's up the path, else the default."""
    instance, path, namespace = project
    if (instance, path) in assignments:
        return assignments[(instance, path)]
    parts = namespace.split("/")
    for n in range(len(parts), 0, -1):
        if (instance, "/".join(parts[:n])) in assignments:
            return assignments[(instance, "/".join(parts[:n]))]
    return default


async def load(db: asyncpg.Pool | asyncpg.Connection) -> tuple[dict[int, Profile], dict[tuple[str, str], int], int]:
    profiles = {r["id"]: Profile(r["id"], r["name"], r["exposure"], r["sso"], r["data"], r["criticality"], r["is_default"])
                for r in await db.fetch("SELECT * FROM env_profiles")}
    assignments = {(r["instance"], r["path"]): r["profile_id"] for r in await db.fetch("SELECT instance, path, profile_id FROM env_assignments")}
    return profiles, assignments, next(p.id for p in profiles.values() if p.is_default)


# The finding's vector: the one of the source the cyber cell retained for this project (most precise scope, then latest), else the highest.
RETAINED = ("(SELECT f->'scores'->d.source->>'vector' FROM cert_decisions d WHERE d.key = f->>'key' AND d.status = 'active'"
            f" AND d.direction = 'source' AND d.expires_at > now() AND {applies('d')}"
            " ORDER BY array_position(ARRAY['project', 'group', 'instance', 'org'], d.scope), length(coalesce(d.path, '')) DESC, d.decided_at DESC LIMIT 1)")
FINDINGS_WITH_VECTOR = (
    f"SELECT p.id, p.instance, p.path, p.namespace_path, f->>'key' AS key, coalesce({RETAINED}, f->>'vector') AS vector, f->>'severity' AS severity"
    " FROM projects p JOIN project_status s ON s.project_id = p.id, jsonb_array_elements(s.vuln_findings) f"
    " WHERE p.enabled AND f->>'vector' IS NOT NULL")


async def refresh(db: asyncpg.Pool) -> dict[str, int]:
    """Scores every open finding with a vector in its project's environment, replacing vuln_env whole."""
    profiles, assignments, default = await load(db)
    rows = []
    for f in await db.fetch(FINDINGS_WITH_VECTOR):
        pid = resolve((f["instance"], f["path"], f["namespace_path"]), assignments, default)
        if s := score(f["vector"], profiles[pid]):
            rows.append((f["id"], f["key"], pid, s.vector, s.effective, s.base, s.env, s.severity))
    # One row per (project, key): a key found twice in a project (GitLab and DT) keeps its first vector.
    rows = list({(r[0], r[1]): r for r in reversed(rows)}.values())
    async with db.acquire() as conn, conn.transaction():
        # Two refreshes at once (two profile changes) would both insert after both deleted: one at a time.
        await conn.execute("SELECT pg_advisory_xact_lock(4712)")
        await conn.execute("DELETE FROM vuln_env")
        await conn.copy_records_to_table("vuln_env", records=rows,
                                         columns=["project_id", "key", "profile_id", "vector", "effective", "base_score", "env_score", "env_severity"])
    return {"scored": len(rows)}


RANK = ("critical", "high", "medium", "low", "info", "unknown")


async def simulate(db: asyncpg.Pool, changed: dict[int, Profile] | None = None,
                   assign: dict[tuple[str, str], int | None] | None = None) -> dict[str, int]:
    """What a profile or assignment change would do before it is saved: findings whose environmental severity goes down or up, and projects touched."""
    profiles, assignments, default = await load(db)
    after_profiles = profiles | (changed or {})
    after_assign = dict(assignments)
    for k, v in (assign or {}).items():
        if v is None:
            after_assign.pop(k, None)
        else:
            after_assign[k] = v
    lower = higher = 0
    projects: set[int] = set()
    for f in await db.fetch(FINDINGS_WITH_VECTOR):
        where = (f["instance"], f["path"], f["namespace_path"])
        before = score(f["vector"], profiles[resolve(where, assignments, default)])
        after = score(f["vector"], after_profiles[resolve(where, after_assign, default)])
        if before is None or after is None or before.severity == after.severity:
            continue
        projects.add(f["id"])
        if RANK.index(after.severity) > RANK.index(before.severity):
            lower += 1
        else:
            higher += 1
    return {"lower": lower, "higher": higher, "projects": len(projects)}
