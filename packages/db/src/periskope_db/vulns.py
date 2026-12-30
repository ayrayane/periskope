"""Priority, SSVC response and correction deadline of an open finding: one definition for the API, the ledger and the alerts."""
from __future__ import annotations

from dataclasses import dataclass

import asyncpg

from periskope_db import settings as hot


def applies(d: str) -> str:
    """Decision row d covers project p: the organisation, p's instance, a group holding p, or p itself."""
    return (f"({d}.scope = 'org' OR ({d}.instance = p.instance AND ({d}.scope = 'instance' OR ({d}.scope = 'project' AND p.path = {d}.path)"
            f" OR ({d}.scope = 'group' AND (p.namespace_path = {d}.path OR left(p.namespace_path, length({d}.path) + 1) = {d}.path || '/')))))")


# The cyber cell's decision that holds for finding f of project p: the most precise scope wins (project, group, instance, organisation),
# then the latest taken.
DECISION = (
    "SELECT d.id, d.direction, d.response, d.decided_at FROM cert_decisions d WHERE d.key = f->>'key' AND d.status = 'active' AND d.expires_at > now()"
    # Retaining a source changes the base vector (environment.refresh), not the response: it never hides a decision on the response.
    " AND d.direction <> 'source'"
    f" AND {applies('d')} ORDER BY array_position(ARRAY['project', 'group', 'instance', 'org'], d.scope), length(coalesce(d.path, '')) DESC,"
    " d.decided_at DESC LIMIT 1")
# A finding f of project p (project_status s) with what is known of its CVE: k (KEV), e (EPSS today), ep (EPSS at its 30-day peak),
# cf (CERT-FR alert), ve (its CVSS in the project's environment), cd (the cyber cell's decision) and lo (its open row in the ledger);
# each empty when unknown.
FINDINGS = ("jsonb_array_elements(s.vuln_findings) f LEFT JOIN vuln_kev k ON k.cve = f->>'key'"
            " LEFT JOIN vuln_epss e ON e.cve = f->>'key' LEFT JOIN vuln_epss_peak ep ON ep.cve = f->>'key'"
            " LEFT JOIN vuln_certfr cf ON cf.cve = f->>'key'"
            # Lateral: an ON clause here may not name p, which sits before the comma.
            " LEFT JOIN LATERAL (SELECT * FROM vuln_env v WHERE v.project_id = p.id AND v.key = f->>'key') ve ON true"
            " LEFT JOIN LATERAL (SELECT x.* FROM vuln_ledger x WHERE x.project_id = p.id AND x.key = f->>'key' AND x.closed_at IS NULL) lo ON true"
            f" LEFT JOIN LATERAL ({DECISION}) cd ON true")
# Periskope's own feeds first, else what Dependency-Track says of its finding.
KEV = "(k.cve IS NOT NULL OR coalesce((f->>'kev')::boolean, false))"
# Exploited: in CISA's KEV catalogue or in a CERT-FR alert.
EXPLOITED = f"({KEV} OR cf.cve IS NOT NULL)"
EPSS = "coalesce(ep.score, e.score, (f->>'epss')::real)"
# The severity and vector in the project's environment (its profile), else the base ones.
SEVERITY = "coalesce(ve.env_severity, f->>'severity')"
VECTOR = "coalesce(ve.effective, f->>'vector')"
EXPOSED = "exposed(f, p.topics)"
# The first detection in the project. Dependency-Track dates a finding from the version it is in, and each release is a new version: the ledger
# remembers the first one, or shipping again with the flaw would start its deadline again. It also dates a finding its source does not.
DETECTED = "least((f->>'detected_at')::timestamptz, lo.opened_at)"
# The deadline runs from the latest of: the first detection, the exploitation becoming known, the EPSS crossing the threshold.
# A decision moves it too (rules().start).
START = (f"CASE WHEN {DETECTED} IS NOT NULL THEN greatest({DETECTED},"
         f" CASE WHEN {EXPLOITED} THEN least(k.date_added, cf.published)::timestamptz END, ep.above_since::timestamptz) END")
RESPONSES = ("immediate", "out_of_cycle", "scheduled", "deferred")


@dataclass(frozen=True)
class Rules:
    """How urgent each open finding is. `found`, after « FROM projects p JOIN project_status s ON …, », gives the findings f with what is
    known of them (FINDINGS) and their judgement j, computed once each: `priority`; `policy`, the response before any decision of the cyber
    cell; `response`, the one that holds; `hours`, its delay; `start`, what it runs from; `deadline_at`; `late`. « deferred » has no delay:
    neither late nor on time."""
    found: str
    # Hours by response; « deferred » has none.
    hours: dict[str, int]


async def rules(db: asyncpg.Pool | asyncpg.Connection) -> Rules:
    """Priority: exploited (KEV, CERT-FR) is critical; a likely exploitation (EPSS at or above the threshold) raises the severity one level,
    an unlikely one brings a critical down to high; without EPSS, the severity. The severity is the one in the project's environment.
    Response: SSVC from exploitation, exposure (environment) and automatability (effective vector), then the dev-only scope, the CERT's
    decision and the floor (respond); its deadline runs from START."""
    conf = await hot.load(db)
    threshold = conf.epss_high_pct / 100
    hours = {"immediate": conf.sla_immediate_days * 24, "out_of_cycle": conf.sla_out_of_cycle_days * 24, "scheduled": conf.sla_scheduled_days * 24}
    of = lambda r: f"CASE {r} " + " ".join(f"WHEN '{k}' THEN {v}" for k, v in hours.items()) + " END"
    # One step after the other, each read by the next: written into one another, a finding would be judged ten times per query. OFFSET 0
    # keeps PostgreSQL from doing just that.
    steps = [
        ("known", (f"{EXPLOITED} AS exploited, {EPSS} AS epss, {SEVERITY} AS severity, {VECTOR} AS vector, {EXPOSED} AS exposed,"
                  f" coalesce(k.ransomware, false) AS ransomware, coalesce((f->>'dev_only')::boolean, false) AS dev_only, {START} AS start")),
        ("told", f"ssvc(known.exploited, known.epss, {threshold}, known.severity, known.vector, known.exposed, known.ransomware) AS base"),
        # respond() changes nothing for a dependency that runs and has no decision: most of them.
        ("ruled", "CASE WHEN known.dev_only THEN respond(told.base, true, NULL, NULL, known.exploited, known.exposed) ELSE told.base END AS policy"),
        ("held", "CASE WHEN cd.direction IS NULL THEN ruled.policy ELSE respond(told.base, known.dev_only, cd.direction, cd.response, known.exploited, known.exposed) END AS response"),
        # A decision that lowers runs from the day it is taken. One that raises too, but never past the deadline the policy already gave:
        # start = latest of the policy's start and the decision, at most where the new, shorter delay ends on the old deadline.
        ("timed", (f"{of('held.response')} AS hours, CASE WHEN cd.direction = 'lower' THEN greatest(known.start, cd.decided_at)"
                  f" WHEN cd.direction = 'raise' THEN greatest(known.start, least(cd.decided_at, known.start + make_interval(hours => {of('ruled.policy')} - {of('held.response')})))"
                  " ELSE known.start END AS start")),
        ("j", ("ruled.policy, held.response, timed.hours, timed.start, timed.start + make_interval(hours => timed.hours) AS deadline_at,"
              " coalesce(timed.start + make_interval(hours => timed.hours) < now(), false) AS late,"
              f" CASE WHEN known.exploited THEN 'critical' WHEN known.epss >= {threshold} THEN (CASE known.severity WHEN 'medium' THEN 'high' WHEN 'low' THEN 'medium' ELSE 'critical' END)"
              " WHEN known.epss IS NOT NULL AND known.severity = 'critical' THEN 'high' ELSE known.severity END AS priority")),
    ]
    return Rules(FINDINGS + "".join(f" CROSS JOIN LATERAL (SELECT {columns} OFFSET 0) {name}" for name, columns in steps), hours)


# Status of a DT finding: open, not concerned (VEX: not affected, false positive), an accepted exception, or resolved.
STATUS = ("CASE WHEN f.state = 'RESOLVED' THEN 'resolved' WHEN f.state IN ('NOT_AFFECTED', 'FALSE_POSITIVE') THEN 'not_concerned'"
          " WHEN f.suppressed OR f.response IN ('WILL_NOT_FIX', 'CAN_NOT_FIX') THEN 'exception' ELSE 'open' END")
# STATUS = 'open', as conditions PostgreSQL can estimate: on the CASE it expects a handful of rows and joins two hundred thousand one by one.
OPEN = ("coalesce(f.state, '') NOT IN ('RESOLVED', 'NOT_AFFECTED', 'FALSE_POSITIVE') AND NOT f.suppressed"
        " AND coalesce(f.response, '') NOT IN ('WILL_NOT_FIX', 'CAN_NOT_FIX')")
# A closure that is a fix and held: the same finding back within the week was none (a scan or a source missing for an hour).
HELD = ("l.fixed AND NOT EXISTS (SELECT 1 FROM vuln_ledger x WHERE x.project_id = l.project_id AND x.key = l.key"
        " AND x.opened_at >= l.closed_at AND x.opened_at < l.closed_at + interval '7 days')")


# The open lines l of the measured projects p (project_status s): what every count and list reads. A project no longer measured keeps its
# lines, unknown rather than corrected, and counts nowhere.
OPEN_LINES = "vuln_ledger l JOIN projects p ON p.id = l.project_id AND l.closed_at IS NULL JOIN project_status s ON s.project_id = p.id AND s.vulns IS NOT NULL"
# What a line keeps of its finding: written again only when it changes, since this runs every five minutes over every finding there is.
KEPT = ("priority", "response", "deadline_at", "title", "severity", "kev", "contested")


async def ledger(db: asyncpg.Pool, project_id: int | None = None) -> dict[str, int]:
    """Opens a ledger row for each open finding not yet in it, keeps what it says of it current, closes those gone. Of every project, or of
    the one just analysed."""
    r = await rules(db)
    now = {"priority": "j.priority", "response": "j.response", "deadline_at": "coalesce(j.start, now()) + make_interval(hours => j.hours)", "title": "f->>'title'",
           "severity": "f->>'severity'", "kev": KEV, "contested": "coalesce((f->>'contested')::boolean, false)"}
    # Written apart, so that one project is an index lookup: this follows each of the night's analyses.
    one = "p.id = $1" if project_id else "$1::bigint IS NULL"
    current = (f"SELECT p.id AS project_id, f->>'key' AS key, coalesce({DETECTED}, now()) AS opened_at, {', '.join(f'{now[c]} AS {c}' for c in KEPT)}"
               f" FROM projects p JOIN project_status s ON s.project_id = p.id, {r.found} WHERE p.enabled AND s.vuln_findings IS NOT NULL AND {one}"
               f" AND (lo.opened_at IS NULL OR ({', '.join(f'lo.{c}' for c in KEPT)}) IS DISTINCT FROM ({', '.join(now[c] for c in KEPT)}))")
    async with db.acquire() as conn, conn.transaction():
        # The scheduler's pass, an analysis and a decision at once would wait for each other's lines: one at a time.
        await conn.execute("SELECT pg_advisory_xact_lock(4714)")
        # Back within the week: it had never left (the new version's SBOM read before its CVEs were found, a scan missing for a day). Its row
        # goes on, with its first detection and its deadline.
        back = await conn.execute(
            "UPDATE vuln_ledger l SET closed_at = NULL, fixed = true FROM (SELECT DISTINCT ON (x.project_id, x.key) x.project_id, x.key, x.opened_at"
            " FROM vuln_ledger x JOIN projects p ON p.id = x.project_id AND p.enabled JOIN project_status s ON s.project_id = x.project_id"
            f" WHERE x.closed_at > now() - interval '7 days' AND {one} AND EXISTS (SELECT 1 FROM jsonb_array_elements(s.vuln_findings) f WHERE f->>'key' = x.key)"
            " AND NOT EXISTS (SELECT 1 FROM vuln_ledger o WHERE o.project_id = x.project_id AND o.key = x.key AND o.closed_at IS NULL)"
            " ORDER BY x.project_id, x.key, x.closed_at DESC) b WHERE l.project_id = b.project_id AND l.key = b.key AND l.opened_at = b.opened_at", project_id)
        opened = await conn.execute(
            # Reopened after a fix with its old detection date: opened now, so the earlier row stays as it was.
            f"INSERT INTO vuln_ledger (project_id, key, opened_at, response_at, {', '.join(KEPT)}) SELECT DISTINCT ON (c.project_id, c.key) c.project_id, c.key,"
            " CASE WHEN EXISTS (SELECT 1 FROM vuln_ledger x WHERE x.project_id = c.project_id AND x.key = c.key AND x.opened_at = c.opened_at AND x.closed_at IS NOT NULL)"
            f" THEN now() ELSE c.opened_at END, c.opened_at, {', '.join(f'c.{c}' for c in KEPT)} FROM ({current}) c"
            f" ON CONFLICT (project_id, key) WHERE closed_at IS NULL DO UPDATE SET {', '.join(f'{c} = excluded.{c}' for c in KEPT)},"
            " response_at = CASE WHEN vuln_ledger.response = excluded.response THEN vuln_ledger.response_at ELSE now() END", project_id)
        # Closed: gone from a project still measured. A project that is no longer measured keeps its rows open (unknown, not fixed). Not a
        # fix when a version that runs still carries it, declared an accepted risk or not concerned.
        closed = await conn.execute(
            "UPDATE vuln_ledger l SET closed_at = now(), fixed = NOT EXISTS (SELECT 1 FROM dt_findings f JOIN dt_projects b ON b.uuid = f.project"
            f" WHERE b.project_id = l.project_id AND f.key = l.key AND b.active AND {STATUS} IN ('exception', 'not_concerned'))"
            " FROM (SELECT s.project_id, ARRAY(SELECT f->>'key' FROM jsonb_array_elements(s.vuln_findings) f) AS keys FROM project_status s"
            f"  JOIN projects p ON p.id = s.project_id WHERE s.vuln_findings IS NOT NULL AND {one} OFFSET 0) s"
            " WHERE l.closed_at IS NULL AND s.project_id = l.project_id AND NOT (l.key = ANY(s.keys))", project_id)
    return {"upserted": int(opened.split()[-1]), "closed": int(closed.split()[-1]), "back": int(back.split()[-1])}
