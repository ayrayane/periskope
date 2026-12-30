"""Following CVEs through, from the ledger: one definition of « late », « corrected on time » and « nobody on it » for the screens, the
register and the weekly message."""
from __future__ import annotations

from datetime import datetime
from typing import Any

import asyncpg

from periskope_db.vulns import HELD, RESPONSES

# A CVE in a project p: its line in the ledger (l) and the GitLab issue opened from Periskope for it (i). An open line of a project no longer
# measured is unknown: it counts nowhere.
MEASURED = "vuln_ledger l JOIN projects p ON p.id = l.project_id JOIN project_status s ON s.project_id = p.id AND (l.closed_at IS NOT NULL OR s.vulns IS NOT NULL)"
LINES = f"{MEASURED} LEFT JOIN cve_issues i ON i.project_id = l.project_id AND i.key = l.key"
# Who is on it, as the issue says: no issue, one nobody holds, one somebody holds, a merge request tied to it, an issue closed while the CVE is
# still in what runs, or one GitLab did not show (not read yet, or confidential to the service token).
STAGES = ("none", "open", "taken", "mr", "closed", "unread")
STAGE = ("CASE WHEN i.iid IS NULL THEN 'none' WHEN i.state IS NULL THEN 'unread' WHEN i.state = 'closed' THEN 'closed' WHEN i.mrs > 0 THEN 'mr'"
         " WHEN cardinality(i.assignees) > 0 THEN 'taken' ELSE 'open' END")
# Nobody works on it: a closed issue is no longer anybody's either.
NOBODY = ("none", "open", "closed")
LATE = "(l.closed_at IS NULL AND l.deadline_at < now())"
# What cannot wait: to fix now, or past its deadline.
URGENT = "(l.closed_at IS NULL AND (l.response = 'immediate' OR l.deadline_at < now()))"
# The month and the quarter the figures look back on.
MONTH, QUARTER = "interval '30 days'", "interval '90 days'"


async def figures(db: asyncpg.Pool | asyncpg.Connection, where: str, params: list, key: str = "NULL::text") -> list[dict[str, Any]]:
    """The follow-up of each child (`key`, an SQL expression on p) of the projects `where` keeps: what is open, urgent and late today and a
    month ago, what came and was corrected in the month, how much of the last three months' was on time, and who is on the urgent ones.
    They add up from the children to the scope."""
    count = lambda what: f"count(*) FILTER (WHERE {what})"
    rows = await db.fetch(
        f"SELECT key, {count('is_open')} AS open, {count("is_open AND response = 'immediate'")} AS immediate, {count('late')} AS overdue, min(deadline_at) FILTER (WHERE late) AS oldest,"
        f" {count('was_open')} AS open_before, {count(f'was_open AND deadline_at < now() - {MONTH}')} AS overdue_before,"
        f" {count(f'opened_at >= now() - {MONTH}')} AS opened, {count(f'held AND closed_at >= now() - {MONTH}')} AS fixed,"
        # On time over what was due: corrected, or still open past its deadline. « 100 % on time » must not hide a backlog.
        f" {count('held AND deadline_at IS NOT NULL OR late')} AS due, {count('held AND closed_at <= deadline_at')} AS on_time,"
        f" {count("held AND response = 'immediate'")} AS immediate_fixed,"
        f" coalesce(sum(extract(epoch FROM closed_at - opened_at) / 86400) FILTER (WHERE held AND response = 'immediate'), 0)::float AS immediate_days,"
        f" {', '.join(f"{count(f"urgent AND stage = '{s}'")} AS on_{s}" for s in STAGES)} FROM ("
        # Each line judged once: OFFSET 0 keeps the subquery from being written into every count that reads it.
        f"  SELECT {key} AS key, l.opened_at, l.closed_at, l.deadline_at, l.response, l.closed_at IS NULL AS is_open, {LATE} AS late, {URGENT} AS urgent, {STAGE} AS stage,"
        f"  l.opened_at < now() - {MONTH} AND (l.closed_at IS NULL OR l.closed_at >= now() - {MONTH}) AS was_open, l.closed_at IS NOT NULL AND {HELD} AS held"
        f"  FROM {LINES} WHERE {where} AND (l.closed_at IS NULL OR l.closed_at >= now() - {QUARTER}) OFFSET 0) l GROUP BY key", *params)
    return [{**{k: v for k, v in r.items() if not k.startswith("on_") or k == "on_time"}, "stages": {s: r[f"on_{s}"] for s in STAGES}} for r in rows]


async def since(db: asyncpg.Pool | asyncpg.Connection, where: str, params: list) -> datetime | None:
    """The first day the scope's CVEs were followed: what was closed before is not known."""
    return await db.fetchval(f"SELECT min(l.seen_at) FROM vuln_ledger l JOIN projects p ON p.id = l.project_id WHERE {where}", *params)


async def by_month(db: asyncpg.Pool | asyncpg.Connection, where: str, params: list, months: int) -> list[dict[str, Any]]:
    """Month by month, at most `months` and none before the first one followed: what came, what was corrected and how fast, what was open
    and late at its end (today for the one under way)."""
    month = "date_trunc('month', {})::date"
    begun = await since(db, where, params)
    first = await db.fetchval(f"SELECT greatest({month.format('now()')} - make_interval(months => $1 - 1), {month.format('coalesce($2, now())')})::date", months, begun)
    # One line per combination of months, counted in one pass; what came before the first month is only stock.
    n = f"${len(params) + 1}::date"
    late = "CASE WHEN l.deadline_at IS NOT NULL AND greatest(l.opened_at, l.deadline_at) < coalesce(l.closed_at, now()) THEN greatest(l.opened_at, l.deadline_at) END"
    lines = await db.fetch(
        f"SELECT greatest({month.format('l.opened_at')}, ({n} - interval '1 day')::date) AS opened, {month.format('l.closed_at')} AS closed, greatest({month.format(late)}, CASE WHEN {late} IS NOT NULL THEN ({n} - interval '1 day')::date END) AS late,"
        f" l.response, l.closed_at IS NOT NULL AND {HELD} AS held, l.closed_at <= l.deadline_at OR l.deadline_at IS NULL AS on_time, count(*) AS n, sum(extract(epoch FROM l.closed_at - l.opened_at) / 86400)::float AS days"
        f" FROM {MEASURED} WHERE {where} AND (l.closed_at IS NULL OR l.closed_at >= {n}) GROUP BY 1, 2, 3, 4, 5, 6", *params, first)
    out = []
    for m in await db.fetch(f"SELECT generate_series({n.replace(str(len(params) + 1), '1')}, now(), interval '1 month')::date AS month", first):
        at = m["month"]
        fixed = [x for x in lines if x["held"] and x["closed"] == at]
        still = [x for x in lines if x["opened"] <= at and (x["closed"] is None or x["closed"] > at)]
        add = lambda rows: sum(x["n"] for x in rows)
        speed = {}
        for k in RESPONSES:
            mine = [x for x in fixed if x["response"] == k]
            speed[k] = round(sum(x["days"] for x in mine) / add(mine), 1) if mine else None
        urgent = [x for x in fixed if x["response"] == "immediate"]
        out.append({"month": at.isoformat(), "opened": add(x for x in lines if x["opened"] == at), "fixed": add(fixed), "open_stock": add(still),
                    "overdue_stock": add(x for x in still if x["late"] and x["late"] <= at), "immediate_fixed": add(urgent), "immediate_on_time": add(x for x in urgent if x["on_time"]), "days": speed})
    return out


def total(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """The scope's own figures: the sum of its children's, and the oldest delay among them."""
    adds = ("open", "immediate", "overdue", "open_before", "overdue_before", "opened", "fixed", "due", "on_time", "immediate_fixed", "immediate_days")
    return {**{k: sum(r[k] for r in rows) for k in adds}, "oldest": min((r["oldest"] for r in rows if r["oldest"]), default=None),
            "stages": {s: sum(r["stages"][s] for r in rows) for s in STAGES}}
