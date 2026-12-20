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
# cf (CERT-FR alert), ve (its CVSS in the project's environment) and cd (the cyber cell's decision); each empty when unknown.
FINDINGS = ("jsonb_array_elements(s.vuln_findings) f LEFT JOIN vuln_kev k ON k.cve = f->>'key'"
            " LEFT JOIN vuln_epss e ON e.cve = f->>'key' LEFT JOIN vuln_epss_peak ep ON ep.cve = f->>'key'"
            " LEFT JOIN vuln_certfr cf ON cf.cve = f->>'key'"
            # Lateral: an ON clause here may not name p, which sits before the comma.
            " LEFT JOIN LATERAL (SELECT * FROM vuln_env v WHERE v.project_id = p.id AND v.key = f->>'key') ve ON true"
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
# The deadline runs from the latest of: the first detection, the exploitation becoming known, the EPSS crossing the threshold.
# A decision moves it too (rules().start).
START = (f"CASE WHEN f->>'detected_at' IS NOT NULL THEN greatest((f->>'detected_at')::timestamptz,"
         f" CASE WHEN {EXPLOITED} THEN least(k.date_added, cf.published)::timestamptz END, ep.above_since::timestamptz) END")
RESPONSES = ("immediate", "out_of_cycle", "scheduled", "deferred")


@dataclass(frozen=True)
class Rules:
    priority: str
    response: str
    deadline: str
    # Hours by response; « deferred » has none.
    hours: dict[str, int]
    # The response before any CERT decision: what the policy and the environment say alone.
    policy: str = ""
    start: str = START


async def rules(db: asyncpg.Pool | asyncpg.Connection) -> Rules:
    """Priority: exploited (KEV, CERT-FR) is critical; a likely exploitation (EPSS at or above the threshold) raises the severity one level,
    an unlikely one brings a critical down to high; without EPSS, the severity. The severity is the one in the project's environment.
    Response: SSVC from exploitation, exposure (environment) and automatability (effective vector), then the dev-only scope, the CERT's
    decision and the floor (respond); its deadline runs from START."""
    conf = await hot.load(db)
    threshold = conf.epss_high_pct / 100
    priority = (f"(CASE WHEN {EXPLOITED} THEN 'critical'"
                f" WHEN {EPSS} >= {threshold} THEN (CASE {SEVERITY} WHEN 'medium' THEN 'high' WHEN 'low' THEN 'medium' ELSE 'critical' END)"
                f" WHEN {EPSS} IS NOT NULL AND {SEVERITY} = 'critical' THEN 'high' ELSE {SEVERITY} END)")
    policy = f"ssvc({EXPLOITED}, {EPSS}, {threshold}, {SEVERITY}, {VECTOR}, {EXPOSED}, coalesce(k.ransomware, false))"
    dev_only = "coalesce((f->>'dev_only')::boolean, false)"
    response = f"respond({policy}, {dev_only}, cd.direction, cd.response, {EXPLOITED}, {EXPOSED})"
    hours = {"immediate": conf.sla_immediate_days * 24, "out_of_cycle": conf.sla_out_of_cycle_days * 24, "scheduled": conf.sla_scheduled_days * 24}
    of = lambda r: f"CASE {r} " + " ".join(f"WHEN '{k}' THEN {v}" for k, v in hours.items()) + " END"
    alone = f"respond({policy}, {dev_only}, NULL, NULL, {EXPLOITED}, {EXPOSED})"
    # A decision that lowers runs from the day it is taken. One that raises too, but never past the deadline the policy already gave:
    # start = latest of the policy's start and the decision, at most where the new, shorter delay ends on the old deadline.
    start = (f"CASE WHEN cd.direction = 'lower' THEN greatest({START}, cd.decided_at)"
             f" WHEN cd.direction = 'raise' THEN greatest({START}, least(cd.decided_at, {START} + make_interval(hours => {of(alone)} - {of(response)})))"
             f" ELSE {START} END")
    return Rules(priority, response, of(response), hours, alone, start)


def overdue(r: Rules) -> str:
    """Open past its deadline; a finding without a detection date, or deferred, counts as neither late nor on time."""
    return f"({r.start} + make_interval(hours => {r.deadline}) < now())"


# A closure that held: the same finding back within the week was no fix (a scan or a source missing for an hour), and counts as none.
HELD = ("NOT EXISTS (SELECT 1 FROM vuln_ledger x WHERE x.project_id = l.project_id AND x.key = l.key"
        " AND x.opened_at >= l.closed_at AND x.opened_at < l.closed_at + interval '7 days')")


async def ledger(db: asyncpg.Pool) -> dict[str, int]:
    """Opens a ledger row for each open finding not yet in it, keeps its priority and deadline current, closes those gone."""
    r = await rules(db)
    current = (f"SELECT p.id AS project_id, f->>'key' AS key, coalesce((f->>'detected_at')::timestamptz, now()) AS opened_at,"
               f" {r.priority} AS priority, {r.response} AS response,"
               f" coalesce({r.start}, now()) + make_interval(hours => {r.deadline}) AS deadline_at"
               f" FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS} WHERE p.enabled AND s.vuln_findings IS NOT NULL")
    async with db.acquire() as conn, conn.transaction():
        opened = await conn.execute(
            # Reopened after a fix with its old detection date: opened now, so the earlier row stays as it was.
            "INSERT INTO vuln_ledger (project_id, key, opened_at, priority, response, deadline_at) SELECT DISTINCT ON (c.project_id, c.key) c.project_id, c.key,"
            " CASE WHEN EXISTS (SELECT 1 FROM vuln_ledger x WHERE x.project_id = c.project_id AND x.key = c.key AND x.opened_at = c.opened_at AND x.closed_at IS NOT NULL)"
            f" THEN now() ELSE c.opened_at END, c.priority, c.response, c.deadline_at FROM ({current}) c"
            " ON CONFLICT (project_id, key) WHERE closed_at IS NULL DO UPDATE SET priority = excluded.priority, response = excluded.response,"
            " deadline_at = excluded.deadline_at")
        # Closed: gone from a project still measured. A project that is no longer measured keeps its rows open (unknown, not fixed).
        closed = await conn.execute(
            "UPDATE vuln_ledger l SET closed_at = now() FROM project_status s WHERE l.closed_at IS NULL AND s.project_id = l.project_id"
            " AND s.vuln_findings IS NOT NULL AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(s.vuln_findings) f WHERE f->>'key' = l.key)")
    return {"upserted": int(opened.split()[-1]), "closed": int(closed.split()[-1])}
