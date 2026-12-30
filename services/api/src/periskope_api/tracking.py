"""« Suivi »: where a scope stands on its CVEs and which way it goes, team by team, who is on the urgent ones, and the register that proves it.
Read from the ledger; a viewer follows only the projects they may see.

No `from __future__ import annotations` here: FastAPI resolves the closure-local dependencies from real annotations."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from periskope_db import Viewer
from periskope_db.tracking import LATE, LINES, NOBODY, STAGE, URGENT, figures, since, total
from periskope_db.vulns import RESPONSES

from periskope_api.dtrack import issue_of
from periskope_api.fixit import enabled
from periskope_api.sheet import day, table

RESPONSE_FR = {"immediate": "Immédiat", "out_of_cycle": "Hors cycle", "scheduled": "Planifié", "deferred": "Différé"}
SEVERITY_FR = {"critical": "critique", "high": "haute", "medium": "moyenne", "low": "basse", "info": "info"}


def router(state: dict[str, Any], current, scoped, child_key) -> APIRouter:
    Me = Annotated[Viewer, Depends(current)]
    Env = Annotated[Literal["prod", "test", "dev", "none"] | None, Query(alias="env")]
    r = APIRouter(prefix="/api/v1/tracking")

    @r.get("")
    async def follow(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> dict:
        """The scope's figures and those of each child, the one to call first on top: its workspaces, its groups, then its projects once
        there is no group left to tell apart."""
        where, params = scoped(me, instance, namespace, environment)
        keyed = [*params]
        rows = await figures(state["db"], where, keyed, child_key(instance, namespace, keyed))
        level = "instance" if not instance else "group"
        if level == "group" and {x["key"] for x in rows} <= {""}:
            level, rows = "project", await figures(state["db"], where, params, "p.path")
        rows.sort(key=lambda x: (-x["overdue"], -x["immediate"], -x["open"], x["key"]))
        # Deltas need a month of follow-up behind them: before, what was closed is not known, and the stock seems to rise by itself.
        whole, begun = total(rows), await since(state["db"], where, params)
        followed = begun is not None and begun <= datetime.now(UTC) - timedelta(days=30)
        return {"level": level, "since": begun, "followed_a_month": followed, "total": whole, "rows": rows[:200], "row_count": len(rows)}

    @r.get("/urgent")
    async def urgent(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None, late: bool = False,
                     who: Literal["nobody", "none", "open", "taken", "mr", "closed", "unread"] | None = None,
                     offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)) -> dict:
        """What cannot wait, line by line: each CVE to fix now or past its deadline in each project, the latest first, with who is on it."""
        where, params = scoped(me, instance, namespace, environment)
        conds = [where, LATE if late else URGENT]
        if who:
            params.append(list(NOBODY) if who == "nobody" else [who])
            conds.append(f"{STAGE} = ANY(${len(params)}::text[])")
        rows = await state["db"].fetch(
            f"SELECT p.instance, p.path, l.key, l.title, l.response, l.opened_at, l.deadline_at, {STAGE} AS stage, i.iid, i.url, i.assignees, i.mrs, i.state"
            f" FROM {LINES} WHERE {' AND '.join(conds)} ORDER BY l.deadline_at NULLS LAST, array_position(ARRAY{list(RESPONSES)}, l.response), p.instance, p.path, l.key"
            f" OFFSET {offset} LIMIT {limit + 1}", *params)
        items = [{**{k: x[k] for k in ("instance", "path", "key", "title", "response", "opened_at", "deadline_at", "stage")},
                  "issue": issue_of(x), "can_issue": enabled(x["instance"]) is not None} for x in rows[:limit]]
        return {"items": items, "next_offset": offset + limit if len(rows) > limit else None}

    @r.get("/register.csv")
    async def register(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> StreamingResponse:
        """The register: every CVE ever followed in every project of the scope, open or closed, with its dates, its deadline and who was on it."""
        where, params = scoped(me, instance, namespace, environment)
        sql = (f"SELECT p.instance, p.namespace_path, p.path, p.topics, l.*, i.url, i.state, i.assignees, i.mrs, f.components FROM {LINES}"
               # What carries it today, when a version that runs still does.
               " LEFT JOIN LATERAL (SELECT string_agg(DISTINCT x.component_name || ' ' || coalesce(x.component_version, ''), ', ') AS components"
               "  FROM dt_findings x JOIN dt_projects b ON b.uuid = x.project WHERE b.project_id = l.project_id AND x.key = l.key AND b.active) f ON true"
               f" WHERE {where} ORDER BY p.instance, p.path, l.opened_at, l.key")
        now = datetime.now(UTC)

        def line(x: Any) -> list[list]:
            end, due = x["closed_at"] or now, x["deadline_at"]
            status = ("ouverte" if x["closed_at"] is None else "corrigée" if x["fixed"] else "risque accepté ou non concernée")
            return [[x["instance"], x["namespace_path"], x["path"].rsplit("/", 1)[-1], " ".join(t for t in ("prod", "test", "dev") if t in x["topics"]), x["key"], x["title"],
                    x["components"], SEVERITY_FR.get(x["severity"]), RESPONSE_FR.get(x["response"]), "oui" if x["kev"] else "non", day(x["opened_at"]), day(due), day(x["closed_at"]), status,
                    None if due is None else "non" if end > due else "oui" if x["closed_at"] else "en cours", (end - x["opened_at"]).days,
                    max(0, (end - due).days) if due else None, x["url"], {"opened": "ouverte", "closed": "fermée"}.get(x["state"]), " ".join(x["assignees"] or []), x["mrs"]]]
        name = "-".join(v for v in ("periskope-registre-cve", instance, namespace, environment, now.strftime("%Y-%m-%d")) if v)
        return table(state["db"], sql, params, name, ["workspace", "groupe", "projet", "environnement", "CVE", "titre", "composants", "sévérité", "réponse", "exploitée (KEV)", "détectée le",
                                                      "échéance", "fermée le", "état", "dans les délais", "jours ouverte", "jours de retard", "issue", "état de l'issue",
                                                      "responsables", "merge requests"], line)

    return r
