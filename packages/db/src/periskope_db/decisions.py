"""The cyber cell's decisions on a CVE: what was known when one was taken, and lifting it when the threat changes or its time runs out."""
from __future__ import annotations

import json
from typing import Any

import asyncpg

from periskope_db import settings as hot

# The reasons a decision may give, by direction: VEX's « not affected » justifications to lower, the threat or context to raise.
JUSTIFICATIONS: dict[str, frozenset[str]] = {
    "lower": frozenset({"runtime", "path", "config", "input", "protection"}),
    "not_affected": frozenset({"runtime", "path", "config", "input"}),
    "raise": frozenset({"threat", "exploit", "internet", "critical"}),
    "confirm": frozenset(),
    # Retaining one source's score: the reason is the comment, required.
    "source": frozenset(),
}
# What is known of a CVE now, each part false or empty without data: exploited (KEV, DT's flag), CERT-FR, EPSS at its peak, highest base CVSS,
# and each source's vector (a decision retaining one source is lifted when any of them changes).
FACTS = (
    "SELECT EXISTS (SELECT 1 FROM vuln_kev k WHERE k.cve = {key}) OR EXISTS (SELECT 1 FROM dt_findings x WHERE x.key = {key} AND x.kev) AS kev,"
    " EXISTS (SELECT 1 FROM vuln_certfr c WHERE c.cve = {key}) AS certfr,"
    " (SELECT coalesce(p.score, e.score) FROM vuln_epss e FULL JOIN vuln_epss_peak p USING (cve) WHERE cve = {key}) AS epss,"
    # The highest base score any source gives, not the retained one: retaining a source is no threat change.
    " coalesce((SELECT max((x.value->>'score')::double precision) FROM project_status s, jsonb_array_elements(s.vuln_findings) f,"
    "  jsonb_each(f->'scores') x WHERE f->>'key' = {key}), (SELECT max(v.base_score) FROM vuln_env v WHERE v.key = {key})) AS cvss,"
    " (SELECT coalesce(jsonb_agg(v ORDER BY v), '[]') FROM (SELECT DISTINCT coalesce(x.source, '') || ' ' || x.vector AS v FROM dt_findings x"
    "  WHERE x.key = {key} AND x.vector IS NOT NULL) y) AS vectors")


async def facts(db: asyncpg.Pool | asyncpg.Connection, key: str) -> dict[str, Any]:
    """The snapshot a decision keeps: a later change in any of these lifts it."""
    row = dict(await db.fetchrow(FACTS.format(key="$1"), key))
    row["vectors"] = json.loads(row["vectors"]) if isinstance(row["vectors"], str) else row["vectors"]
    return row


def recorded(action: str, update: str) -> str:
    """The update, each decision it closes written to the audit log: nobody decided it, the auditor still reads when and why it ended."""
    return (f"WITH done AS ({update} RETURNING id, key, closed_reason) INSERT INTO audit_log (actor, action, target, after)"
            f" SELECT 'periskope', '{action}', 'cve:' || key, jsonb_build_object('id', id, 'reason', closed_reason) FROM done")


def fr(number: str) -> str:
    """A number in SQL written the French way, one decimal: 60,0."""
    return f"replace(round({number}, 1)::text, '.', ',')"


async def lapse(db: asyncpg.Pool) -> dict[str, int]:
    """Lifts the active decisions whose threat changed since (entered KEV or a CERT-FR alert, EPSS past the threshold, CVSS raised), and
    those past their end: the policy applies again and the cyber cell finds them in its queue."""
    threshold = (await hot.load(db)).epss_high_pct / 100
    now = FACTS.format(key="d.key")
    was_epss, was_cvss = fr("(d.snapshot->>'epss')::numeric * 100"), fr("(d.snapshot->>'cvss')::numeric")
    lapsed = await db.execute(recorded("decision.lapse",
        "UPDATE cert_decisions SET status = 'lapsed', closed_at = now(), closed_reason = w.reason FROM ("
        "  SELECT d.id AS decision, coalesce(CASE"
        # A raise already says the threat is worse, a retained source is about the score: a worse threat lifts neither.
        "   WHEN d.direction IN ('raise', 'source') THEN NULL"
        "   WHEN n.kev AND NOT coalesce((d.snapshot->>'kev')::boolean, false) THEN 'entrée dans KEV'"
        "   WHEN n.certfr AND NOT coalesce((d.snapshot->>'certfr')::boolean, false) THEN 'alerte CERT-FR'"
        f"  WHEN n.epss >= {threshold} AND coalesce((d.snapshot->>'epss')::double precision, 0) < {threshold}"
        f"    THEN 'EPSS passé de ' || coalesce({was_epss} || ' %', 'inconnu') || ' à ' || {fr('n.epss::numeric * 100')} || ' %'"
        # Double precision on both sides: as real, 6.1 reads 6.0999999 and every such score would « rise » to itself.
        "   WHEN n.cvss > (d.snapshot->>'cvss')::double precision"
        f"    THEN 'score CVSS revu de ' || {was_cvss} || ' à ' || {fr('n.cvss::numeric')}"
        "  END, CASE WHEN d.direction = 'source' AND n.vectors <> coalesce(d.snapshot->'vectors', n.vectors) THEN 'une source a revu son score' END) AS reason"
        f"  FROM cert_decisions d, LATERAL ({now}) n WHERE d.status = 'active') w"
        " WHERE cert_decisions.id = w.decision AND w.reason IS NOT NULL"))
    expired = await db.execute(recorded("decision.expire",
        "UPDATE cert_decisions SET status = 'expired', closed_at = now(), closed_reason = 'durée écoulée' WHERE status = 'active' AND expires_at <= now()"))
    return {"lapsed": int(lapsed.split()[-1]), "expired": int(expired.split()[-1])}
