"""Periskope REST API: reads PostgreSQL only; writes are limited to launches, scope and project settings."""
from __future__ import annotations

import asyncio
import base64
import csv
import io
import json
import math
import re
import time
from collections import Counter
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal
from zoneinfo import ZoneInfo

import asyncpg
from arq import create_pool
from arq.connections import RedisSettings
from fastapi import APIRouter, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi import params as fastapi_params
from fastapi.dependencies.utils import get_flat_params
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from periskope_core import labels
from periskope_core.catalog import CHECKS, FIXES
from periskope_core.diff import diff
from periskope_core.referential import ACTIVITIES, REFERENTIAL_VERSION
from periskope_core.roadmap import roadmap
from periskope_core.scope import ScopeDecision, Target, effective
from periskope_core.settings import env, queue
from periskope_db import Viewer, connect, runs
from periskope_db import scope as scope_db
from periskope_db import settings as hot
from periskope_db.vulns import EPSS, FINDINGS, KEV, RESPONSES, SEVERITY, Rules, overdue, rules
from pydantic import BaseModel, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from periskope_api import admin as admin_routes
from periskope_api import cert as cert_routes
from periskope_api import dtrack as dt_routes
from periskope_api import fixit as fixit_routes
from periskope_api.auth import Settings, Verifier, viewer

BRANCH_WAIT_S = 3.0
state: dict[str, Any] = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    state["db"] = await connect(min_size=2, max_size=20)
    state["arq"] = await create_pool(RedisSettings.from_dsn(env("VALKEY_URL", "redis://localhost:6379")))
    state["verifier"] = Verifier(Settings.from_env(), env("OIDC_CA_FILE", "") or None)
    yield
    await state["arq"].aclose()
    await state["db"].close()


KNOWN_PARAMS: dict[int, frozenset[str]] = {}


class UnknownParam(Exception):
    """A filter the route does not know; answered by unknown_param."""


def known_params(request: Request) -> None:
    """A misspelt filter (`environment` for `env`, `base` for `against`) would widen the answer without a word: refused instead."""
    route = request.scope["route"]
    known = KNOWN_PARAMS.get(id(route))
    if known is None:
        known = KNOWN_PARAMS[id(route)] = frozenset(
            f.alias for f in get_flat_params(route.dependant) if isinstance(f.field_info, fastapi_params.Query))
    if unknown := sorted(set(request.query_params) - known):
        raise UnknownParam(f"paramètre inconnu : {', '.join(unknown)} (acceptés : {', '.join(sorted(known)) or 'aucun'})")


# The route map is public only when asked for (chart value api.docs): it tells an attacker where to knock.
DOCS = env("API_DOCS", "false") == "true"
app = FastAPI(title="Periskope", lifespan=lifespan, openapi_url="/api/v1/openapi.json" if DOCS else None,
              docs_url="/api/v1/docs" if DOCS else None, redoc_url=None, dependencies=[Depends(known_params)],
              # A final slash is a missing route: the redirect told a reserved route apart from none, and left for http:// behind the ingress.
              redirect_slashes=False)
app.add_middleware(GZipMiddleware, minimum_size=1024)


@app.middleware("http")
async def api_headers(request: Request, call_next):
    """The API answers with personal data: no cache keeps it, no browser guesses its type. The shell's own headers are nginx's."""
    answer = await call_next(request)
    answer.headers["Cache-Control"] = "no-store"
    answer.headers["X-Content-Type-Options"] = "nosniff"
    return answer
api = APIRouter(prefix="/api/v1")


def problem(status: int, detail: Any) -> JSONResponse:
    titles = {400: "Requête invalide", 401: "Non authentifié", 403: "Interdit", 404: "Introuvable", 409: "Conflit",
              422: "Données invalides", 428: "Connexion GitLab requise", 429: "Trop de requêtes", 503: "Indisponible"}
    body = {"type": "about:blank", "title": titles.get(status, "Erreur"), "status": status,
            "detail": detail if isinstance(detail, str) else json.dumps(detail, default=str)}
    return JSONResponse(body, status_code=status, media_type="application/problem+json")


# Starlette's: a route that does not exist answers in the same shape as a refused one.
@app.exception_handler(StarletteHTTPException)
async def http_error(_: Request, e: StarletteHTTPException) -> JSONResponse:
    # A wrong method on a route reads like a missing route: 405 would tell a reserved route exists.
    if e.status_code == 405:
        return problem(404, "Not Found")
    answer = problem(e.status_code, e.detail)
    answer.headers.update(e.headers or {})
    return answer


RESERVED = ("/api/v1/admin", "/api/v1/cert", "/api/v1/profiles")


@app.exception_handler(UnknownParam)
async def unknown_param(request: Request, e: UnknownParam) -> JSONResponse:
    """The check runs before the token and the role are read: whoever may not call the route gets that refusal, never its filters."""
    if not request.url.path.endswith(("/health", "/callback")):
        try:
            me = who() if (who := app.dependency_overrides.get(current)) else await current(request.headers.get("authorization"))
        except HTTPException as refused:
            return await http_error(request, refused)
        if request.url.path.startswith(RESERVED) and not (me.admin or me.reads_all or me.cyber):
            return problem(404, "Not Found")
    return problem(422, str(e))


@app.exception_handler(RequestValidationError)
async def validation_error(_: Request, e: RequestValidationError) -> JSONResponse:
    # In French, field by field: the screens show this detail as it is.
    return problem(422, " ; ".join(f"{'.'.join(str(x) for x in err['loc'] if x != 'body') or 'requête'} : {VALIDATION_FR.get(err['type'], err['msg'])}"
                                   for err in e.errors()))


# A value PostgreSQL cannot take (a NUL byte, an integer past 64 bits, a cursor of another sort) came from the request: it is the
# client's error, never a 500. The class covers SQL state 22 only, so a broken query still fails loudly.
@app.exception_handler(asyncpg.DataError)
async def data_error(_: Request, __: asyncpg.DataError) -> JSONResponse:
    return problem(422, "valeur non permise (caractère nul, nombre hors limites ou type inattendu)")


VALIDATION_FR = {"missing": "obligatoire", "string_too_short": "trop court ou vide", "string_too_long": "trop long", "too_long": "trop d'éléments",
                 "greater_than_equal": "trop petit", "less_than_equal": "trop grand", "literal_error": "valeur non permise",
                 "int_parsing": "nombre entier attendu", "bool_parsing": "oui ou non attendu", "json_invalid": "JSON invalide",
                 "string_type": "texte attendu", "int_type": "nombre entier attendu", "list_type": "liste attendue"}


VIEWER_TTL_S = 60


async def current(authorization: Annotated[str | None, Header()] = None) -> Viewer:
    """The token is checked on every call; the scope built from it is kept a minute per token (well under the 15 min rule)."""
    claims = await state["verifier"].claims(authorization)
    cache = state.setdefault("viewers", {})
    key = (claims["sub"], claims.get("iat"), claims.get("exp"))
    hit = cache.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    v = await viewer(state["db"], state["arq"], state["verifier"], claims)
    # Memberships still being read: the scope is incomplete, built again on the next call rather than held a minute.
    if v.pending:
        return v
    if len(cache) > 10_000:
        cache.clear()
    cache[key] = (time.monotonic() + VIEWER_TTL_S, v)
    return v


Me = Annotated[Viewer, Depends(current)]


async def audit(actor: Viewer, action: str, target: str, before: Any = None, after: Any = None) -> None:
    await state["db"].execute("INSERT INTO audit_log (actor, action, target, before, after) VALUES ($1, $2, $3, $4, $5)",
                              actor.username, action, target, before, after)


async def project_row(me: Viewer, instance: str, path: str) -> dict:
    """A project the viewer may see; anything else is 404, since existence itself is information."""
    where, params = me.where("p", 3)
    row = await state["db"].fetchrow(
        f"SELECT p.*, s.score, s.coverage, s.last_run_id, s.last_success_at, s.last_error, s.by_dimension, s.statuses, s.vulns, s.dt"
        f" FROM projects p LEFT JOIN project_status s ON s.project_id = p.id WHERE p.instance = $1 AND p.path = $2 AND {where}",
        instance, path, *params)
    if row is None or (not row["enabled"] and not me.admin):
        raise HTTPException(404, "projet introuvable")
    return dict(row)


@api.get("/health")
async def health() -> dict:
    await state["db"].fetchval("SELECT 1")
    await state["arq"].ping()
    # Anonymous: says the service is up and nothing else (instance names and queues are in the admin view).
    return {"status": "ok"}


@api.get("/me")
async def me_(me: Me) -> dict:
    return {"sub": me.sub, "username": me.username, "admin": me.admin, "reads_all": me.reads_all, "cert": me.cert, "manages": sorted(me.read_instances),
            "namespaces": sorted(f"{i}:{n}" for i, n in me.namespaces),
            "maintains": sorted(f"{i}:{n}" for i, n in me.maintains),
            # Instances whose GitLab rights are still being read: the interface waits and asks again.
            "pending": sorted(me.pending),
            # Where each CVE links: the organisation's Vulnerability-Lookup, else the NVD.
            "lookup_url": env("LOOKUP_URL", "").rstrip("/") or None,
            # Without Internet (chart vulnFeeds.nvdLink: false), no link to nvd.nist.gov: the sheet shows DT's copy of the NVD record.
            "nvd_link": env("NVD_LINK", "true") != "false",
            # The tenant's name (chart tenant.name), at the head of the workspaces.
            "tenant": env("TENANT_NAME", "") or None}


@api.get("/instances")
async def list_instances(me: Me) -> list[dict]:
    """Admins see every instance; others only the instances where they can see a project, so names and URLs do not leak."""
    rows = await state["db"].fetch("SELECT slug, name, url, enterprise, last_sync_at FROM gitlab_instances WHERE enabled ORDER BY slug")
    if me.admin or me.reads_all:
        return [dict(r) for r in rows]
    where, params = scoped(me, None, None)
    mine = {r["instance"] for r in await state["db"].fetch(f"SELECT DISTINCT p.instance FROM projects p WHERE {where}", *params)}
    return [dict(r) for r in rows if r["slug"] in mine]


# "name" is the name the list shows, the path's last segment: sorting on the full path looked unsorted.
SORTS = {"score": "s.score", "name": "lower(regexp_replace(p.path, '^.*/', ''))", "last_run": "s.last_success_at"}


# A project's environment is a GitLab topic it carries (any case); "none" stands for the projects carrying none of them.
ENVS = ("prod", "test", "dev")
# Read from ?env=; the argument is named environment, `env` being the settings reader.
Env = Annotated[Literal["prod", "test", "dev", "none"] | None, Query(alias="env")]
NO_ENV = "NOT (p.topics && ARRAY[" + ", ".join(f"'{e}'" for e in ENVS) + "])"


def scoped(me: Viewer, instance: str | None, namespace: str | None, environment: str | None = None, disabled: bool = False) -> tuple[str, list]:
    """The viewer's enabled projects (`disabled` adds the others), narrowed to one GitLab instance, one group with its subgroups, and one environment."""
    where, params = me.where("p", 1)
    conds = [where] if disabled else [where, "p.enabled"]
    if environment == "none":
        conds.append(NO_ENV)
    elif environment:
        params.append(environment)
        conds.append(f"${len(params)} = ANY(p.topics)")
    if instance:
        params.append(instance)
        conds.append(f"p.instance = ${len(params)}")
    if namespace:
        params.append(namespace)
        n = f"${len(params)}"
        conds.append(f"(p.namespace_path = {n} OR left(p.namespace_path, length({n}) + 1) = {n} || '/')")
    return " AND ".join(conds), params


@api.get("/groups")
async def list_groups(me: Me) -> list[dict]:
    """Groups holding visible projects, per instance, with what the tree needs to roll counts and scores up to parents."""
    where, params = scoped(me, None, None)
    rows = await state["db"].fetch(
        # Measured as in the portfolio: a group whose every last analysis failed shows no score, not the old one.
        f"SELECT p.instance, p.namespace_path AS path, count(*) AS projects, count(*) FILTER (WHERE NOT {UNMEASURED}) AS measured,"
        f" coalesce(sum(s.score) FILTER (WHERE NOT {UNMEASURED}), 0) AS score_sum"
        f" FROM projects p LEFT JOIN project_state s ON s.project_id = p.id WHERE {where} GROUP BY 1, 2 ORDER BY 1, 2", *params)
    return [dict(r) for r in rows]


@dataclass
class ListFilters:
    """The portfolio list's filters, shared with its CSV export: what is exported is what the list shows."""
    q: str | None = Query(None, max_length=100)
    below_target: bool = False
    failed: bool = False
    stale: bool = False
    never: bool = False
    unmeasured: bool = False
    foundation_missing: bool = False
    trend: Literal["up", "down"] | None = None
    vuln_coverage: Literal["reporting", "clean", "blind", "unmeasured"] | None = None

    def conditions(self, params: list) -> list[str]:
        """SQL conditions on `p` (projects) and `s` (project_status); their values go to the end of `params`."""
        def arg(value: Any) -> str:
            params.append(value)
            return f"${len(params)}"
        conds = []
        if self.q:
            conds.append(f"strpos(lower(p.path), lower({arg(self.q)})) > 0")
        if self.below_target:
            conds.append(f"s.score < 100 AND NOT {UNMEASURED}")
        if self.failed:
            conds.append("s.last_error IS NOT NULL")
        if self.stale:
            conds.append("s.last_success_at < now() - interval '7 days'")
        if self.never:
            conds.append("s.last_run_id IS NULL")
        if self.unmeasured:
            conds.append(UNMEASURED)
        if self.foundation_missing:
            conds.append(FOUNDATION_MISSING)
        if self.trend:
            conds.append(f"s.score {'>' if self.trend == 'up' else '<'} {BEFORE} {'+' if self.trend == 'up' else '-'} 1")
        if self.vuln_coverage:
            conds.append(f"{COVERAGE} = {arg(self.vuln_coverage)}")
        return conds


@api.get("/projects")
async def list_projects(
    me: Me,
    filters: Annotated[ListFilters, Depends()],
    instance: str | None = None,
    namespace: str | None = None,
    environment: Env = None,
    sort: Literal["score", "name", "last_run"] = "name",
    dir: Literal["asc", "desc"] | None = None,
    cursor: str | None = None,
    limit: int = Query(50, ge=1, le=200),
) -> dict:
    """The portfolio reads project_state, never runs: it pages on an index."""
    where, params = scoped(me, instance, namespace, environment)
    conds = [where, *filters.conditions(params)]
    def arg(value: Any) -> str:
        params.append(value)
        return f"${len(params)}"
    key = SORTS[sort]
    descending = (dir or ("asc" if sort == "name" else "desc")) == "desc"
    # Keyset on (sort key, id) in either direction; NULL keys sort last.
    order = f"{key} {'DESC' if descending else 'ASC'} NULLS LAST, p.id"
    if cursor:
        try:
            last_key, last_id = json.loads(base64.urlsafe_b64decode(cursor))
            # A cursor of another sort reads as a bad request, not as a value of the wrong type in the query.
            if not isinstance(last_id, int) or not (last_key is None or isinstance(last_key, str if sort != "score" else (int, float))):
                raise TypeError
            # The cursor carries a date as text; the query compares dates.
            if sort == "last_run" and last_key is not None:
                last_key = datetime.fromisoformat(last_key)
        except (ValueError, TypeError):
            raise HTTPException(400, "curseur invalide") from None
        if last_key is None:
            conds.append(f"{key} IS NULL AND p.id > {arg(last_id)}")
        else:
            past = "<" if descending else ">"
            conds.append(f"({key} {past} {arg(last_key)} OR ({key} = {arg(last_key)} AND p.id > {arg(last_id)}) OR {key} IS NULL)")
    # The page first, then the latest run of its rows only: never one lookup per project of the whole portfolio.
    rows = await state["db"].fetch(
        f"SELECT page.*, (SELECT status FROM runs WHERE project_id = page.id AND branch = page.default_branch ORDER BY created_at DESC LIMIT 1)"
        f" AS last_status FROM (SELECT p.id, p.instance, p.path, p.namespace_path, p.default_branch, p.target_level, p.topics, s.score, s.coverage, s.vulns,"
        f" s.last_success_at, s.last_error, s.last_run_id, {practices(len(params) + 1)} AS practices, {COVERAGE} AS vuln_coverage"
        f" FROM projects p LEFT JOIN project_status s ON s.project_id = p.id"
        f" WHERE {' AND '.join(conds)} ORDER BY {order} LIMIT {limit + 1}) page", *params, NAMES, LEVELS)
    # What is urgent, for this page's projects only; `vulns` null says it is not measured.
    r = await rules(state["db"])
    urgent = {x["id"]: x for x in await state["db"].fetch(
        f"SELECT p.id, {urgent_counts(r, '$2')} FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS}"
        " WHERE p.id = ANY($1::bigint[]) GROUP BY p.id", [x["id"] for x in rows[:limit]], list(r.hours))}
    items = [{**dict(x), **{k: urgent[x["id"]][k] if x["id"] in urgent else 0 for k in ("immediate", "overdue")}} for x in rows[:limit]]
    nxt = None
    if len(rows) > limit:
        last = items[-1]
        sort_value = {"score": last["score"], "name": last["path"].rsplit("/", 1)[-1].lower(), "last_run": last["last_success_at"]}[sort]
        nxt = base64.urlsafe_b64encode(json.dumps([sort_value, last["id"]], default=str).encode()).decode()
    return {"items": items, "next_cursor": nxt}


SEVERITIES = ("critical", "high", "medium", "low", "info", "unknown")


def urgent_counts(r: Rules, timed: str) -> str:
    """The two urgent figures of a scope: to fix now, and past the deadline. `timed`: the responses with one, « deferred » has none."""
    return (f"count(*) FILTER (WHERE {r.response} = 'immediate') AS immediate,"
            f" count(*) FILTER (WHERE {r.response} = ANY({timed}) AND {overdue(r)}) AS overdue")


def vuln(severity: str) -> str:
    return f"coalesce((s.vulns->>'{severity}')::int, 0)"


NAMES, LEVELS = [a.name for a in ACTIVITIES.values()], [a.level for a in ACTIVITIES.values()]
# Level 1, the foundation: at a low maturity it is the goal that moves, not the target level everyone misses.
LEVEL_1 = "ARRAY[" + ", ".join("'" + n.replace("'", "''") + "'" for n in NAMES if ACTIVITIES[n].level == 1) + "]::text[]"
FOUNDATION = (f"(s.statuses IS NOT NULL AND NOT EXISTS (SELECT 1 FROM jsonb_each(s.statuses) d WHERE d.key = ANY({LEVEL_1})"
              " AND d.value->>'status' IN ('not_implemented', 'partial', 'unknown')))")
# The default branch's score 30 days ago: the latest successful analysis before then on the check catalogue of the current one, since
# an upgrade that adds or retires checks moves scores without anybody moving (NULL: none that old, or on another catalogue).
BEFORE = ("(SELECT r.score FROM runs r WHERE r.project_id = p.id AND r.branch = p.default_branch AND r.status = 'succeeded'"
          " AND r.score IS NOT NULL AND r.created_at < now() - interval '30 days'"
          " AND r.catalog_version = (SELECT l.catalog_version FROM runs l WHERE l.id = s.last_run_id) ORDER BY r.created_at DESC LIMIT 1)")
# The catalogue a project's monthly point was computed on: its last analysis of that month or before.
CATALOG_AT = ("(SELECT r.catalog_version FROM runs r WHERE r.project_id = p.id AND r.branch = p.default_branch AND r.status = 'succeeded'"
              " AND r.score IS NOT NULL AND r.created_at < {month} + interval '1 month' ORDER BY r.created_at DESC LIMIT 1)")
UNMEASURED = "(s.last_run_id IS NULL OR s.last_error IS NOT NULL)"
FOUNDATION_MISSING = f"(s.statuses IS NOT NULL AND NOT {UNMEASURED} AND NOT {FOUNDATION})"


def practices(n: int) -> str:
    """The practices behind a project's score, counted by status up to its target level ($n, $n+1: activity names and levels); NULL before any analysis."""
    count = lambda st: f"count(*) FILTER (WHERE d.value->>'status' = '{st}')"
    return (f"CASE WHEN s.statuses IS NULL THEN NULL ELSE (SELECT jsonb_build_object('done', {count('implemented')}, 'partial', {count('partial')},"
            f" 'missing', {count('not_implemented')}, 'unknown', {count('unknown')}, 'counted', count(*))"
            f" FROM jsonb_each(s.statuses) d JOIN unnest(${n}::text[], ${n + 1}::int[]) AS lv(name, level) ON lv.name = d.key"
            " WHERE lv.level <= p.target_level AND d.value->>'status' NOT IN ('not_applicable', 'out_of_scope')) END")


# Can the vulnerability count of a project be trusted? Zero means nothing without an SBOM (CycloneDX report) for GitLab to match CVEs against.
SBOM = "(SELECT r.results->'gitlab.sbom_artifact'->>'status' FROM runs r WHERE r.id = s.last_run_id)"
# With Dependency-Track, a project whose running bricks all carry an SBOM is measured by DT whatever its pipeline publishes.
DT_SBOM = "(s.dt IS NOT NULL AND NOT jsonb_path_exists(s.dt, '$[*] ? (@.sbom == false)'))"
COVERAGE = (f"CASE WHEN s.last_run_id IS NULL AND s.dt IS NULL THEN 'unmeasured' WHEN {' + '.join(vuln(k) for k in SEVERITIES)} > 0 THEN 'reporting'"
            f" WHEN {DT_SBOM} THEN 'clean' WHEN {SBOM} = 'fail' OR s.dt IS NOT NULL THEN 'blind'"
            f" WHEN {SBOM} = 'pass' AND s.vulns IS NOT NULL THEN 'clean' ELSE 'unmeasured' END")


@api.get("/projects/summary")
async def projects_summary(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> dict:
    """The portfolio's headline figures over the viewer's scope (or one instance, group or environment of it), with the same definitions as the list filters."""
    where, params = scoped(me, instance, namespace, environment)
    # Projects per environment, whatever the environment asked for: the figures of the selector that switches between them.
    every, every_params = scoped(me, instance, namespace)
    envs = await state["db"].fetchrow(
        f"SELECT {', '.join(f"count(*) FILTER (WHERE '{e}' = ANY(p.topics)) AS {e}" for e in ENVS)}, count(*) FILTER (WHERE {NO_ENV}) AS none,"
        f" count(*) AS total FROM projects p WHERE {every}", *every_params)
    # Each project's foundation and its score 30 days ago are computed once: OFFSET 0 keeps the subquery from being inlined into every
    # count that reads them.
    row = await state["db"].fetchrow(
        # analysed: projects with at least one run, whatever its outcome. measured: whose last analysis succeeded, the complement of
        # unmeasured; the average score, coverage and score bands are theirs, so the headline never mixes a stale score in.
        f"SELECT count(*) AS total, count(s.last_run_id) AS analysed, count(*) FILTER (WHERE NOT {UNMEASURED}) AS measured,"
        f" avg(s.score) FILTER (WHERE NOT {UNMEASURED}) AS score, avg(s.coverage) FILTER (WHERE NOT {UNMEASURED}) AS coverage,"
        f" count(*) FILTER (WHERE s.score < 100 AND NOT {UNMEASURED}) AS below_target, count(*) FILTER (WHERE s.last_error IS NOT NULL) AS failed,"
        f" count(*) FILTER (WHERE s.last_run_id IS NULL) AS never, count(*) FILTER (WHERE s.score >= 75 AND NOT {UNMEASURED}) AS high,"
        f" count(*) FILTER (WHERE s.score >= 50 AND s.score < 75 AND NOT {UNMEASURED}) AS mid,"
        f" count(*) FILTER (WHERE s.score < 50 AND NOT {UNMEASURED}) AS low,"
        # The foundation over the measured projects only, as the headline: a failed analysis is counted in unmeasured, not here.
        f" count(*) FILTER (WHERE s.foundation AND NOT {UNMEASURED}) AS foundation_ok, count(*) FILTER (WHERE s.statuses IS NOT NULL AND NOT {UNMEASURED} AND NOT s.foundation) AS foundation_missing,"
        f" count(*) FILTER (WHERE {UNMEASURED}) AS unmeasured,"
        f" count(*) FILTER (WHERE s.score > s.before + 1) AS improving, count(*) FILTER (WHERE s.score < s.before - 1) AS declining,"
        f" count(s.before) AS compared,"
        f" count(s.vulns) AS vulns_measured, count(s.statuses) AS with_statuses, {', '.join(f'sum({vuln(k)}) AS vulns_{k}' for k in SEVERITIES)}"
        f" FROM (SELECT s.*, {FOUNDATION} AS foundation, {BEFORE} AS before FROM projects p LEFT JOIN project_status s ON s.project_id = p.id"
        f" WHERE {where} OFFSET 0) s", *params)
    # The open vulnerabilities of the scope, and the projects most exposed (critical first, then high).
    exposed = await state["db"].fetch(
        f"SELECT p.instance, p.path, s.vulns FROM projects p JOIN project_status s ON s.project_id = p.id"
        f" WHERE {where} AND ({vuln('critical')} + {vuln('high')}) > 0 ORDER BY {vuln('critical')} DESC, {vuln('high')} DESC, p.path LIMIT 5", *params)
    row = dict(row)
    measured = row.pop("vulns_measured")
    vulns = {k: row.pop(f"vulns_{k}") or 0 for k in SEVERITIES}
    dims = await state["db"].fetch(
        "SELECT d.key AS dimension, avg(d.value::text::float) AS score FROM projects p JOIN project_state s ON s.project_id = p.id,"
        f" jsonb_each(s.by_dimension) d WHERE {where} AND jsonb_typeof(d.value) = 'number' GROUP BY d.key ORDER BY d.key", *params)
    # Each practice of the scope up to its project's target level, counted by status in one pass over the statuses: the practices missing
    # somewhere (most missing first), and the average practices per analysed project by status, what the mean score stands for.
    n = len(params) + 1
    st = "d.value->>'status'"
    per = await state["db"].fetch(
        f"SELECT d.key AS activity, max(lv.level) AS level, count(*) FILTER (WHERE {st} = 'implemented') AS done,"
        f" count(*) FILTER (WHERE {st} = 'partial') AS partial, count(*) FILTER (WHERE {st} = 'not_implemented') AS not_done,"
        f" count(*) FILTER (WHERE {st} = 'unknown') AS unknown, count(*) FILTER (WHERE {st} NOT IN ('not_applicable', 'out_of_scope')) AS counted"
        f" FROM projects p JOIN project_state s ON s.project_id = p.id, jsonb_each(s.statuses) d, unnest(${n}::text[], ${n + 1}::int[]) AS lv(name, level)"
        f" WHERE {where} AND lv.name = d.key AND lv.level <= p.target_level GROUP BY d.key", *params, NAMES, LEVELS)
    gaps = sorted(({"activity": g["activity"], "level": g["level"], "missing": g["partial"] + g["not_done"], "partial": g["partial"], "measured": g["done"] + g["partial"] + g["not_done"]}
                   for g in per if g["partial"] + g["not_done"]), key=lambda g: (-g["missing"], g["level"], g["activity"]))
    analysed = row.pop("with_statuses")
    practices_avg = {"projects": analysed, **{k: sum(g[c] for g in per) / analysed for k, c in (
        ("done", "done"), ("partial", "partial"), ("missing", "not_done"), ("unknown", "unknown"), ("counted", "counted"))}} if analysed else None
    r = await rules(state["db"])
    late = await state["db"].fetch(
        f"SELECT {r.response} AS response, count(*) AS n, count(*) FILTER (WHERE {overdue(r)}) AS overdue,"
        f" count(f->>'detected_at') AS dated, count(*) FILTER (WHERE {KEV}) AS kev"
        f" FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS} WHERE {where} GROUP BY 1", *params)
    feeds = {r_["name"]: dict(r_) for r_ in await state["db"].fetch("SELECT name, fetched_at, rows, published, error FROM vuln_feeds")}
    sources = [dict(x) for x in await state["db"].fetch("SELECT name, completed_at, error, via FROM vuln_sources ORDER BY via DESC, name")]
    cover = await state["db"].fetch(
        f"SELECT {COVERAGE} AS bucket, count(*) AS n FROM projects p LEFT JOIN project_status s ON s.project_id = p.id WHERE {where} GROUP BY 1", *params)
    lowest = await state["db"].fetch(
        "SELECT p.instance, p.path, s.score, s.coverage, s.last_success_at FROM projects p JOIN project_state s ON s.project_id = p.id"
        f" WHERE {where} AND s.score IS NOT NULL ORDER BY s.score, p.path LIMIT 3", *params)
    return {**row, "envs": dict(envs), "dimensions": {d["dimension"]: d["score"] for d in dims},
            # Each absent practice with its DSOMM family (dimension), the grouping of the profile.
            "gaps": [{**g, "dimension": ACTIVITIES[g["activity"]].dimension} for g in gaps], "lowest": [dict(r) for r in lowest],
            # Average practices per analysed project, by status: what the mean score stands for.
            "practices": practices_avg,
            "vuln_coverage": {b: 0 for b in ("reporting", "clean", "blind", "unmeasured")} | {c["bucket"]: c["n"] for c in cover},
            # None when no project of the scope is measured (GitLab without Ultimate): unknown, not zero.
            "vulns": {**vulns, "total": sum(vulns.values()), "projects": measured, "exposed": [dict(e) for e in exposed],
                      # Findings (one CVE in one project) past their correction deadline, and how many carry a detection date at all.
                      # By SSVC response, which sets the deadline; « deferred » has none.
                      "sla_hours": r.hours, "overdue": {k: sum(x["overdue"] for x in late if x["response"] == k) for k in r.hours},
                      "by_response": {k: sum(x["n"] for x in late if x["response"] == k) for k in RESPONSES},
                      "dated": sum(x["dated"] for x in late if x["response"] in r.hours), "kev": sum(x["kev"] for x in late)} if measured else None,
            # KEV and EPSS: configured or not, and when last read from the mirror.
            "feeds": {n: {"configured": bool(env(v, "")), **feeds.get(n, {})} for n, v in (("kev", "KEV_URL"), ("epss", "EPSS_URL"), ("certfr", "CERTFR_URL"))},
            # Every CVE source with its last completed update (Periskope's feeds, DT's mirrors): older than 2 days, new CVEs go unseen.
            "sources": sources}


def respond_rank(response: str) -> str:
    return f"array_position(ARRAY{list(RESPONSES)}, {response})"


def rank(severity: str) -> str:
    return f"array_position(ARRAY['critical', 'high', 'medium', 'low', 'info', 'unknown'], {severity})"


RANK = rank("f->>'severity'")


@api.get("/vulnerabilities")
async def list_vulnerabilities(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None, q: str | None = Query(None, max_length=100),
                               severity: Literal["critical", "high", "medium", "low", "info", "unknown"] | None = None, contested: bool = False,
                               response: Literal["immediate", "out_of_cycle", "scheduled", "deferred"] | None = None, late: bool = False, kev: bool = False,
                               project: str | None = Query(None, max_length=500)) -> dict:
    """Open vulnerabilities of the scope grouped by CVE (by title without one): worst severity and how many projects each touches.
    `response`, `late` (past its deadline in a project at least) and `kev` (exploited) list what the dashboard counts.
    `project` (a path, with `instance`) narrows it to one project, for its own page."""
    if project and not instance:
        raise HTTPException(422, "project se donne avec instance : un même chemin peut exister sur deux instances")
    # As on the project's own page (project_row): an admin also sees a project no longer tracked.
    where, params = scoped(me, instance, namespace, environment, disabled=bool(project) and me.admin)
    if project:
        params.append(project)
        where += f" AND p.path = ${len(params)}"
    measured = await state["db"].fetchval(
        f"SELECT count(s.vuln_findings) FROM projects p JOIN project_status s ON s.project_id = p.id WHERE {where}", *params)
    if q:
        params.append(q)
        where += f" AND (strpos(lower(f->>'key'), lower(${len(params)})) > 0 OR strpos(lower(f->>'title'), lower(${len(params)})) > 0)"
    # Filtered here, not in the page: past the 1 000 first, a severity the page filtered itself would come back incomplete.
    keep = []
    if severity:
        params.append(SEVERITIES.index(severity) + 1)
        keep.append(f"min({RANK}) = ${len(params)}")
    if contested:
        # The sources disagree on its CVSS score: the CERT arbitrates.
        where += " AND coalesce((f->>'contested')::boolean, false)"
    # shortcut: the 1 000 most severe and widespread; a search or a severity narrows the rest.
    r = await rules(state["db"])
    if response:
        params.append(RESPONSES.index(response) + 1)
        keep.append(f"min({respond_rank(r.response)}) = ${len(params)}")
    if late:
        keep.append(f"bool_or({overdue(r)})")
    if kev:
        keep.append(f"bool_or({KEV})")
    having = f" HAVING {' AND '.join(keep)}" if keep else ""
    rows = await state["db"].fetch(
        f"SELECT f->>'key' AS key, bool_or((f->>'cve')::boolean) AS cve, min(f->>'title') AS title, min({RANK}) AS rank, count(*) AS projects,"
        f" min({respond_rank(r.response)}) AS rrank, bool_or({KEV}) AS kev, max({EPSS}) AS epss, max(e.percentile) AS percentile,"
        f" bool_or(cf.cve IS NOT NULL) AS certfr, bool_or(coalesce((f->>'contested')::boolean, false)) AS contested, bool_or(cd.id IS NOT NULL) AS decided,"
        f" min((f->>'detected_at')::timestamptz) AS detected_at, count(*) FILTER (WHERE {overdue(r)}) AS overdue,"
        # The earliest one: the date the CVE is worked towards, as on its sheet.
        f" min({r.start} + make_interval(hours => {r.deadline})) AS deadline_at"
        f" FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS} WHERE {where}"
        f" GROUP BY 1{having} ORDER BY rrank, rank, overdue DESC, projects DESC, key LIMIT 1000", *params)
    return {"measured": measured, "sla_hours": r.hours,
            "items": [{**{k: x[k] for k in ("key", "cve", "title", "projects", "detected_at", "deadline_at", "overdue", "kev", "certfr", "contested", "decided", "epss", "percentile")},
                       "severity": SEVERITIES[x["rank"] - 1], "response": RESPONSES[x["rrank"] - 1]} for x in rows]}


@api.get("/vulnerabilities/projects")
async def vulnerability_projects(me: Me, key: str = Query(..., max_length=300), instance: str | None = None, namespace: str | None = None, environment: Env = None) -> list[dict]:
    """The scope's projects where this CVE (or finding title) is open."""
    where, params = scoped(me, instance, namespace, environment)
    params.append(key)
    r = await rules(state["db"])
    rows = await state["db"].fetch(
        f"SELECT p.instance, p.path, s.score, s.coverage, f->>'severity' AS severity, f->>'type' AS type, (f->>'detected_at')::timestamptz AS detected_at,"
        f" {r.response} AS response, {KEV} AS kev, cf.cve IS NOT NULL AS certfr, {EPSS} AS epss, f->'envs' AS envs, f->'trees' AS trees, f->'components' AS components,"
        f" {SEVERITY} AS env_severity, ve.base_score, ve.env_score, ve.vector AS env_vector, cd.id AS decision, coalesce((f->>'dev_only')::boolean, false) AS dev_only,"
        f" {r.start} + make_interval(hours => {r.deadline}) AS deadline_at, coalesce({overdue(r)}, false) AS overdue FROM projects p JOIN project_status s ON s.project_id = p.id,"
        f" {FINDINGS} WHERE {where} AND f->>'key' = ${len(params)} ORDER BY {RANK}, detected_at, p.instance, p.path LIMIT 1000", *params)
    return [dict(r) for r in rows]


@api.get("/vulnerabilities/by-project")
async def vulnerabilities_by_project(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None, q: str | None = Query(None, max_length=100),
                                     offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=200)) -> dict:
    """The scope's projects with open vulnerabilities, most urgent first: counts by SSVC response, past their deadline, exploited (KEV)."""
    where, params = scoped(me, instance, namespace, environment)
    if q:
        params.append(q)
        where += f" AND strpos(lower(p.path), lower(${len(params)})) > 0"
    r = await rules(state["db"])
    by = lambda k: f"count(*) FILTER (WHERE {r.response} = '{k}')"
    rows = await state["db"].fetch(
        f"SELECT p.instance, p.path, s.score, s.coverage, count(*) AS total, {', '.join(f'{by(k)} AS {k}' for k in RESPONSES)},"
        f" count(*) FILTER (WHERE {overdue(r)}) AS overdue, count(*) FILTER (WHERE {KEV}) AS kev"
        f" FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS} WHERE {where} GROUP BY p.id, s.score, s.coverage"
        f" ORDER BY {', '.join(f'{k} DESC' for k in RESPONSES)}, overdue DESC, total DESC, p.instance, p.path OFFSET {offset} LIMIT {limit + 1}", *params)
    items = [{"instance": r["instance"], "path": r["path"], "score": r["score"], "coverage": r["coverage"], "total": r["total"],
              "overdue": r["overdue"], "kev": r["kev"], "by_response": {k: r[k] for k in RESPONSES}} for r in rows[:limit]]
    return {"items": items, "next_offset": offset + limit if len(rows) > limit else None}


@api.get("/projects/trend")
async def projects_trend(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None,
                         days: int = Query(30, ge=1, le=365), drop: float = Query(5, ge=0, le=100)) -> dict:
    """Monthly average score of the scope, and the projects whose score fell by more than `drop` points over `days` days."""
    where, params = scoped(me, instance, namespace, environment)
    months = await state["db"].fetch(
        "SELECT h.month, avg(h.score) AS score, count(*) AS projects FROM history_monthly h JOIN projects p ON p.id = h.project_id"
        f" WHERE {where} AND h.score IS NOT NULL AND h.month > now() - interval '12 months' GROUP BY h.month ORDER BY h.month", *params)
    # The month's move on the projects measured both months, on the same check catalogue: an average over other projects or other checks
    # each month moves without anybody moving.
    change = await state["db"].fetchrow(
        "SELECT a.month AS since, avg(h.score - a.score) AS delta, count(*) AS projects FROM history_monthly h JOIN projects p ON p.id = h.project_id"
        " JOIN history_monthly a ON a.project_id = h.project_id AND a.month = h.month - interval '1 month'"
        f" WHERE {where} AND h.score IS NOT NULL AND a.score IS NOT NULL AND h.month = ${len(params) + 1}"
        f" AND {CATALOG_AT.format(month='h.month')} = {CATALOG_AT.format(month='a.month')} GROUP BY a.month",
        *params, months[-1]["month"]) if months else None
    n = len(params)
    declining = await state["db"].fetch(
        # Both scores on the same check catalogue (unknown before 1.11.0 counts as different).
        "SELECT p.instance, p.path, s.score, b.score AS before, b.created_at AS since"
        " FROM projects p JOIN project_state s ON s.project_id = p.id"
        " JOIN LATERAL (SELECT r.score, r.created_at FROM runs r WHERE r.project_id = p.id AND r.branch = p.default_branch"
        f" AND r.status = 'succeeded' AND r.score IS NOT NULL AND r.created_at < now() - make_interval(days => ${n + 1}::int)"
        " AND r.catalog_version = (SELECT l.catalog_version FROM runs l WHERE l.id = s.last_run_id) ORDER BY r.created_at DESC LIMIT 1) b ON true"
        f" WHERE {where} AND s.score < b.score - ${n + 2}::real ORDER BY s.score - b.score, p.path LIMIT 10", *params, days, drop)
    return {"months": [dict(m) for m in months], "change": dict(change) if change else None, "declining": [dict(d) for d in declining]}


def child_key(instance: str | None, namespace: str | None, params: list) -> str:
    """The child of the scope a project falls in: its workspace, then its top group, then the subgroup under the namespace ('' : the
    namespace's own projects)."""
    if namespace:
        params.append(namespace)
        ns = f"${len(params)}"
        return f"CASE WHEN p.namespace_path = {ns} THEN '' ELSE split_part(substr(p.namespace_path, length({ns}) + 2), '/', 1) END"
    return "split_part(p.namespace_path, '/', 1)" if instance else "p.instance"


@api.get("/groups/overview")
async def groups_overview(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> list[dict]:
    """The headline figures of each child of the scope (workspaces, then groups, then subgroups): what to open first. Same definitions
    as the summary: score and bands over the measured projects, the foundation over the measured, vulnerabilities by SSVC response."""
    where, params = scoped(me, instance, namespace, environment)
    key = child_key(instance, namespace, params)
    db = state["db"]
    rows = await db.fetch(
        f"SELECT {key} AS key, count(*) AS total, count(*) FILTER (WHERE NOT {UNMEASURED}) AS measured,"
        f" avg(s.score) FILTER (WHERE NOT {UNMEASURED}) AS score, count(*) FILTER (WHERE {UNMEASURED}) AS unmeasured,"
        f" count(*) FILTER (WHERE {FOUNDATION_MISSING}) AS foundation_missing, count(s.vulns) AS vulns_measured"
        f" FROM projects p LEFT JOIN project_status s ON s.project_id = p.id WHERE {where} GROUP BY 1", *params)
    r = await rules(db)
    vulns = {x["key"]: x for x in await db.fetch(
        f"SELECT {key} AS key, {urgent_counts(r, f'${len(params) + 1}')}"
        f" FROM projects p JOIN project_status s ON s.project_id = p.id, {FINDINGS} WHERE {where} GROUP BY 1", *params, list(r.hours))}
    return [{**dict(x), "immediate": (vulns.get(x["key"]) or {}).get("immediate", 0), "overdue": (vulns.get(x["key"]) or {}).get("overdue", 0)}
            for x in rows]


@api.get("/groups/heatmap")
async def groups_heatmap(me: Me, instance: str | None = None, namespace: str | None = None, environment: Env = None) -> dict:
    """Average score per DSOMM dimension for each child of the scope: instances, then top groups, then subgroups."""
    where, params = scoped(me, instance, namespace, environment)
    key = child_key(instance, namespace, params)
    rows = await state["db"].fetch(
        f"SELECT {key} AS key, d.key AS dimension, avg(d.value::text::float) AS score, count(DISTINCT p.id) AS projects"
        " FROM projects p JOIN project_state s ON s.project_id = p.id, jsonb_each(s.by_dimension) d"
        f" WHERE {where} AND jsonb_typeof(d.value) = 'number' GROUP BY 1, 2 ORDER BY 1, 2", *params)
    out: dict[str, dict] = {}
    for r in rows:
        row = out.setdefault(r["key"], {"key": r["key"], "projects": 0, "cells": {}})
        row["cells"][r["dimension"]] = r["score"]
        row["projects"] = max(row["projects"], r["projects"])
    return {"dimensions": sorted({r["dimension"] for r in rows}), "rows": list(out.values())}


STATUS_FR = {"implemented": "en place", "partial": "partielle", "not_implemented": "absente", "unknown": "indéterminée",
             "not_applicable": "sans objet", "out_of_scope": "écartée"}


def cell(value: Any) -> str:
    """CSV cell safe to open in a spreadsheet: no formula injection from GitLab-controlled text."""
    text = "" if value is None else str(value)
    return "'" + text if text.lstrip(" ")[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@api.get("/projects/export.csv")
async def export_csv(me: Me, filters: Annotated[ListFilters, Depends()], instance: str | None = None, namespace: str | None = None,
                     environment: Env = None, detail: bool = False) -> StreamingResponse:
    """The list as a spreadsheet, same scope and filters: one row per project, or with detail one row per project and practice with its evidence."""
    where, params = scoped(me, instance, namespace, environment)
    where = " AND ".join([where, *filters.conditions(params)])
    sql = ("SELECT p.instance, p.namespace_path, p.path, p.target_level, p.topics, s.score, s.coverage, s.last_success_at, s.last_error, s.statuses"
           + (", r.results, r.id AS run_id, r.commit_sha, r.finished_at, r.catalog_version" if detail else "") + " FROM projects p LEFT JOIN project_status s ON s.project_id = p.id"
           + (" LEFT JOIN runs r ON r.id = s.last_run_id" if detail else "") + f" WHERE {where} ORDER BY p.instance, p.path")
    by_activity: dict[str, list] = {}
    for c in CHECKS:
        by_activity.setdefault(c.activity, []).append(c)

    async def lines():
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        # Dates a spreadsheet reads as dates, in the time zone the screens use, named in the header; whole numbers rounded as the
        # screens do (Python rounds 12.5 to 12).
        tz = env("TIMEZONE", "Europe/Paris")

        def when(at: datetime | None) -> str | None:
            return at.astimezone(ZoneInfo(tz)).strftime("%Y-%m-%d %H:%M") if at else None

        def whole(x: float | None) -> int | None:
            return None if x is None else math.floor(x + 0.5)

        buf.write("\ufeff")  # Excel reads UTF-8 only with a BOM
        if detail:
            # Each line says which analysis it comes from: an evidence without its date, commit and catalogue proves nothing to an auditor.
            w.writerow(["instance", "groupe", "projet", "dimension", "pratique", "niveau", "dans la cible", "statut", "preuves",
                        "analyse", "commit", f"date analyse ({tz})", "catalogue"])
        else:
            w.writerow(["instance", "groupe", "projet", "environnement", "niveau cible", "score", "couverture", f"derniere reussite ({tz})", "en echec",
                        "en place", "partielles", "absentes", "indeterminees"])
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate()
        # A server-side cursor: the whole scope never sits in memory at once.
        async with state["db"].acquire() as conn, conn.transaction():
            n = 0
            async for r in conn.cursor(sql, *params, prefetch=200):
                n += 1
                # Practices the current referential no longer has (until re-analysis after an upgrade) are left out.
                statuses = {name: v for name, v in (r["statuses"] or {}).items() if name in ACTIVITIES}
                if not detail:
                    counts = Counter(v.get("status") for name, v in statuses.items() if ACTIVITIES[name].level <= r["target_level"])
                    w.writerow([cell(x) for x in (r["instance"], r["namespace_path"], r["path"], " ".join(e for e in ENVS if e in r["topics"]), r["target_level"],
                                # Whole numbers, as the screens show them: « 56.3 » reads as text, or a date, in a French spreadsheet.
                                whole(r["score"]), whole(r["coverage"]), when(r["last_success_at"]), r["last_error"],
                                counts["implemented"], counts["partial"], counts["not_implemented"], counts["unknown"])])
                else:
                    results = r["results"] or {}
                    run = (r["run_id"], (r["commit_sha"] or "")[:12], when(r["finished_at"]), r["catalog_version"])
                    # A project never analysed still has its line: its absence from the file would go unnoticed.
                    if not statuses:
                        w.writerow([cell(x) for x in (r["instance"], r["namespace_path"], r["path"], None, None, None, None, "jamais analysé", None, None, None, None, None)])
                    for name, v in sorted(statuses.items()):
                        a = ACTIVITIES[name]
                        proof = " | ".join(f"{c.title} : {results[c.id].get('message', '')}" for c in by_activity.get(name, []) if c.id in results)
                        w.writerow([cell(x) for x in (r["instance"], r["namespace_path"], r["path"], labels.dimension(a.dimension), labels.practice(name), a.level,
                                    "oui" if a.level <= r["target_level"] else "non", STATUS_FR.get(v.get("status"), v.get("status")), proof, *run)])
                # A chunk per 200 projects, not one per row: the response is then several times faster.
                if n % 200 == 0:
                    yield buf.getvalue()
                    buf.seek(0)
                    buf.truncate()
        yield buf.getvalue()

    name = "periskope-" + "-".join(x for x in (instance, namespace, environment, "detail" if detail else "projets") if x) + ".csv"
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)  # query text never reaches the header as is
    return StreamingResponse(lines(), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{name}"'})


class RunRequest(BaseModel):
    branch: str | None = Field(None, max_length=255)


class ProjectPatch(BaseModel):
    target_level: int | None = Field(None, ge=1, le=5)
    sonar_key: str | None = Field(None, max_length=400)
    enabled: bool | None = None


async def branches_of(project: dict, fresh: bool = False) -> list[dict] | None:
    """Branches as the instance's collector last read them (2 min cache); asks it on a miss and waits up to 3 s."""
    arq, key = state["arq"], f"branches:{project['id']}"
    if not fresh and (raw := await arq.get(key)) is not None:
        return json.loads(raw)
    if fresh:
        await arq.delete(key)
    await arq.enqueue_job("list_branches", project["id"], _queue_name=queue(project["instance"]), _job_id=key, _defer_by=timedelta(hours=-1))
    for _ in range(int(BRANCH_WAIT_S / 0.1)):
        await asyncio.sleep(0.1)
        if (raw := await arq.get(key)) is not None:
            return json.loads(raw)
    return None


# Routes with a suffix come before the bare project route: the GitLab path holds slashes.
@api.get("/projects/{instance}/{path:path}/branch-scores")
async def branch_scores(instance: str, path: str, me: Me) -> list[dict]:
    """Each analysed branch: its latest run, whatever its outcome, and its latest successful score (kept branch_run_days days)."""
    p = await project_row(me, instance, path)
    rows = await state["db"].fetch(
        "SELECT b.branch, last.id AS last_id, last.status AS last_status, last.created_at AS last_at,"
        " ok.id AS run_id, ok.score, ok.coverage, ok.finished_at, ok.commit_sha, ok.catalog_version"
        " FROM (SELECT DISTINCT branch FROM runs WHERE project_id = $1) b"
        " JOIN LATERAL (SELECT id, status, created_at FROM runs WHERE project_id = $1 AND branch = b.branch ORDER BY created_at DESC LIMIT 1) last ON true"
        " LEFT JOIN LATERAL (SELECT id, score, coverage, finished_at, commit_sha, catalog_version FROM runs"
        "  WHERE project_id = $1 AND branch = b.branch AND status = 'succeeded' ORDER BY created_at DESC LIMIT 1) ok ON true"
        " ORDER BY b.branch <> $2, b.branch LIMIT 200", p["id"], p["default_branch"])
    # comparable: judged on the same check catalogue as the reference's latest score; else their gap is the catalogue's too.
    ref = next((r["catalog_version"] for r in rows if r["branch"] == p["default_branch"]), None)
    return [{**{k: v for k, v in r.items() if k != "catalog_version"}, "comparable": ref is not None and r["catalog_version"] == ref} for r in rows]


@api.get("/projects/{instance}/{path:path}/branches")
async def project_branches(instance: str, path: str, me: Me, q: str | None = Query(None, max_length=100)) -> list[dict]:
    project = await project_row(me, instance, path)
    found = await branches_of(project)
    if found is None:
        raise HTTPException(503, "liste des branches indisponible pour le moment, réessayez")
    found = [b for b in found if not q or q.lower() in b["name"].lower()]
    return sorted(found, key=lambda b: (not b["default"], b["name"]))[:100]

@api.post("/projects/{instance}/{path:path}/runs", status_code=202)
async def launch(instance: str, path: str, body: RunRequest, me: Me, idempotency_key: Annotated[str | None, Header()] = None) -> dict:
    project = await project_row(me, instance, path)
    if not me.can_maintain(instance, path):
        raise HTTPException(403, "lancement réservé aux mainteneurs du projet")
    arq = state["arq"]
    if idempotency_key and (seen := await arq.get(f"idem:{me.sub}:{idempotency_key}")):
        return json.loads(seen)
    branch = body.branch or project["default_branch"]
    if branch != project["default_branch"]:
        # The branch must exist in GitLab at launch time: read fresh, never from a stale cache.
        found = await branches_of(project, fresh=True)
        if found is None:
            raise HTTPException(503, "liste des branches indisponible pour le moment, réessayez")
        if branch not in {b["name"] for b in found}:
            raise HTTPException(422, f"la branche {branch} n'existe pas dans GitLab")
    count = await arq.incr(f"quota:{me.sub}")
    if count == 1:
        await arq.expire(f"quota:{me.sub}", 3600)
    per_hour = (await hot.load(state["db"])).on_demand_per_hour
    if count > per_hour and not me.admin:
        raise HTTPException(429, f"{per_hour} analyses à la demande par heure au plus")
    try:
        run_id = await runs.create(state["db"], project["id"], branch, "user", me.username)
    except runs.AlreadyActive as e:
        return JSONResponse({"id": e.run_id, "status": "already_active"}, status_code=409)
    # shortcut: a negative defer puts user runs ahead of the nightly backlog; a second queue per priority would be cleaner.
    await arq.enqueue_job("run_analysis", run_id, _queue_name=queue(instance), _job_id=f"run:{run_id}", _defer_by=timedelta(hours=-1))
    await audit(me, "run.launch", f"{instance}:{path}", after={"run": run_id, "branch": branch})
    result = {"id": run_id, "status": "queued"}
    if idempotency_key:
        await arq.set(f"idem:{me.sub}:{idempotency_key}", json.dumps(result), ex=600)
    return result


@api.get("/projects/{instance}/{path:path}/roadmap")
async def project_roadmap(instance: str, path: str, me: Me) -> list[dict]:
    """Retained activities not in place up to the target level, with the step to take for each failing check."""
    p = await project_row(me, instance, path)
    if not p["last_run_id"]:
        return []
    results = await state["db"].fetchval("SELECT results FROM runs WHERE id = $1", p["last_run_id"])
    return roadmap(p["statuses"] or {}, results or {}, p["target_level"])


@api.get("/projects/{instance}/{path:path}/runs")
async def project_runs(instance: str, path: str, me: Me, branch: str | None = None, status: str | None = None,
                       cursor: int | None = None, limit: int = Query(50, ge=1, le=200)) -> dict:
    project = await project_row(me, instance, path)
    rows = await state["db"].fetch(
        "SELECT id, branch, commit_sha, trigger, requested_by, status, created_at, started_at, finished_at, error, score, coverage, reused_from"
        " FROM runs WHERE project_id = $1 AND ($2::text IS NULL OR branch = $2) AND ($3::text IS NULL OR status = $3)"
        " AND ($4::bigint IS NULL OR id < $4) ORDER BY id DESC LIMIT $5",
        project["id"], branch, status, cursor, limit + 1)
    items = [dict(r) for r in rows[:limit]]
    return {"items": items, "next_cursor": items[-1]["id"] if len(rows) > limit else None}


@api.get("/projects/{instance}/{path:path}")
async def project(instance: str, path: str, me: Me) -> dict:
    p = await project_row(me, instance, path)
    p["can_launch"] = me.can_maintain(instance, path)
    if p["last_run_id"]:
        p["last_run"] = dict(await state["db"].fetchrow(
            "SELECT id, commit_sha, finished_at, results, reused_from FROM runs WHERE id = $1", p["last_run_id"]))
    p["active_run"] = await state["db"].fetchval(
        "SELECT id FROM runs WHERE project_id = $1 AND branch = $2 AND status IN ('queued', 'running') ORDER BY id DESC LIMIT 1",
        p["id"], p["default_branch"])
    return p


@api.patch("/projects/{instance}/{path:path}")
async def patch_project(instance: str, path: str, body: ProjectPatch, me: Me) -> dict:
    p = await project_row(me, instance, path)
    if not me.can_maintain(instance, path):
        raise HTTPException(403, "réservé aux mainteneurs du projet")
    changes = body.model_dump(exclude_unset=True)
    if "enabled" in changes and not me.admin:
        raise HTTPException(403, "seul un admin réintègre ou écarte un projet")
    # The key is read with the service token: a maintainer naming another project's key would read its results.
    if "sonar_key" in changes and not me.admin:
        raise HTTPException(403, "seul un admin change la clé SonarQube d'un projet")
    if not changes:
        return {}
    await state["db"].execute(
        "UPDATE projects SET target_level = coalesce($2, target_level), sonar_key = coalesce($3, sonar_key),"
        " sonar_key_manual = sonar_key_manual OR $3 IS NOT NULL, enabled = coalesce($4, enabled),"
        " reinstated = CASE WHEN $4 THEN true ELSE reinstated END, excluded_reason = CASE WHEN $4 THEN NULL ELSE excluded_reason END"
        " WHERE id = $1", p["id"], changes.get("target_level"), changes.get("sonar_key"), changes.get("enabled"))
    await audit(me, "project.update", f"{instance}:{path}", before={k: p[k] for k in changes}, after=changes)
    if "target_level" in changes:
        await scope_db.rescore(state["db"], project_id=p["id"])
    return changes


async def run_row(me: Viewer, run_id: int) -> dict:
    where, params = me.where("p", 2)
    row = await state["db"].fetchrow(
        # Same rule as a project: once no longer tracked, its analyses are out of reach too (admins excepted).
        f"SELECT r.*, p.instance, p.path, p.default_branch FROM runs r JOIN projects p ON p.id = r.project_id WHERE r.id = $1 AND {where}"
        f"{'' if me.admin else ' AND p.enabled'}",
        run_id, *params)
    if row is None:
        raise HTTPException(404, "analyse introuvable")
    return dict(row)


@api.get("/runs/{run_id}")
async def get_run(run_id: int, me: Me) -> dict:
    return await run_row(me, run_id)


@api.get("/runs/{run_id}/evidence")
async def run_evidence(run_id: int, me: Me) -> dict:
    """Raw evidence, kept 14 days; a reused analysis points to the original's.

    `purged` tells an evidence dropped by the retention from a run that never had one (failed, cancelled, still running).
    """
    run = await run_row(me, run_id)
    source = run["reused_from"] or run_id
    # The time bound only prunes the daily partitions: it follows the source run, which may be days older than this one.
    row = await state["db"].fetchrow(
        "SELECT s.status, (SELECT e.evidence FROM run_evidence e WHERE e.run_id = s.id AND e.created_at >= s.created_at - interval '1 day')"
        " AS evidence FROM runs s WHERE s.id = $1", source)
    return {"evidence": row["evidence"], "source_run_id": source, "purged": row["evidence"] is None and row["status"] == "succeeded"}


@api.get("/runs/{run_id}/diff")
async def run_diff(run_id: int, me: Me, against: int | Literal["previous"] | None = None) -> dict:
    """Changes from `against` to this run: a run id, "previous" (the run before it on its branch) or, by default, the reference run."""
    run = await run_row(me, run_id)
    if against == "previous":
        against = await state["db"].fetchval(
            "SELECT id FROM runs WHERE project_id = $1 AND branch = $2 AND status = 'succeeded' AND id < $3 ORDER BY id DESC LIMIT 1",
            run["project_id"], run["branch"], run_id)
        if against is None:
            raise HTTPException(404, "pas d'analyse précédente sur cette branche")
    elif against is None:
        # A branch is compared with the reference; the reference with its own previous analysis.
        if run["branch"] == run["default_branch"]:
            return await run_diff(run_id, me, "previous")
        against = await state["db"].fetchval("SELECT last_run_id FROM project_state WHERE project_id = $1", run["project_id"])
        if against is None:
            raise HTTPException(404, "aucune analyse de référence pour ce projet")
    base = await run_row(me, against)
    if base["project_id"] != run["project_id"]:
        raise HTTPException(422, "les deux analyses doivent porter sur le même projet")
    keys = ("id", "branch", "commit_sha", "finished_at", "score", "coverage", "catalog_version")
    return {
        "before": {k: base[k] for k in keys},
        "after": {k: run[k] for k in keys},
        # Two scores on different check catalogues: the gap may come from the catalogue, not from the project. Unknown is not comparable.
        "comparable": base["catalog_version"] is not None and base["catalog_version"] == run["catalog_version"],
        **diff(base["results"] or {}, run["results"] or {}),
    }


@api.delete("/runs/{run_id}", status_code=204)
async def cancel_run(run_id: int, me: Me) -> None:
    if not me.admin:
        raise HTTPException(403, "réservé aux admins")
    await run_row(me, run_id)
    done = await state["db"].execute("UPDATE runs SET status = 'cancelled', finished_at = now() WHERE id = $1 AND status IN ('queued', 'running')", run_id)
    if done.endswith(" 1"):
        await audit(me, "run.cancel", str(run_id))


@api.get("/checks")
async def checks(me: Me, instance: str | None = None, project: str | None = None) -> list[dict]:
    """The catalogue with the decision in force: the organisation's, or for a project the most precise of its own, its instance's and the organisation's."""
    pid = (await project_row(me, instance, project))["id"] if instance and project else None
    rows = await state["db"].fetch(
        "SELECT target_id, decision, reason, author, updated_at FROM scope_decisions WHERE target = 'check'"
        " AND (instance IS NULL OR (instance = $1 AND (project_id IS NULL OR project_id = $2)))"
        " ORDER BY project_id IS NOT NULL, instance IS NOT NULL", instance if pid else None, pid)
    decisions = {r["target_id"]: dict(r) for r in rows}  # ascending precision: the most precise is written last
    return [{**c._asdict(), "scope": decisions.get(c.id), "fix": FIXES.get(c.id)} for c in CHECKS]


@api.get("/activities")
async def activities(me: Me) -> dict:
    return {"version": REFERENTIAL_VERSION, "items": [a.model_dump() for a in ACTIVITIES.values()]}


class ScopeItem(BaseModel):
    target: Literal["check", "activity"]
    target_id: str = Field(max_length=200)
    decision: Literal["retained", "excluded"]
    reason: str = Field(min_length=3, max_length=500)


class ScopeRequest(BaseModel):
    # Neither: the organisation. instance: that instance. Both: that project.
    instance: str | None = None
    project: str | None = Field(None, description="GitLab path of the project")
    items: list[ScopeItem] = Field(min_length=1, max_length=500)


async def scope_target(me: Viewer, instance: str | None, project: str | None) -> int | None:
    """The project id the decision is for, after checking the viewer may decide at that level."""
    if project is not None:
        if instance is None:
            raise HTTPException(422, "un projet se désigne avec son instance")
        p = await project_row(me, instance, project)
        if not me.can_maintain(instance, project):
            raise HTTPException(403, "dérogation réservée aux mainteneurs du projet")
        return p["id"]
    if not me.admin:
        raise HTTPException(403, "le cadrage du tenant ou d'un workspace est réservé aux admins")
    if instance and not await state["db"].fetchval("SELECT 1 FROM gitlab_instances WHERE slug = $1", instance):
        raise HTTPException(404, "instance inconnue")
    return None


async def after_scope_change(instance: str | None, project_id: int | None) -> None:
    if project_id is not None:
        await scope_db.rescore(state["db"], project_id=project_id)
    else:
        # The whole organisation or an instance: recomputed in the background, the request does not wait.
        task = asyncio.create_task(scope_db.rescore(state["db"], instance=instance))
        state.setdefault("tasks", set()).add(task)
        task.add_done_callback(state["tasks"].discard)


@api.get("/scope")
async def scope(me: Me, instance: str | None = None, project: str | None = None) -> list[dict]:
    """The scope in force for every check and activity at that level, and where each decision comes from."""
    if instance and not (me.admin or me.reads_all) and instance not in me.read_instances | {i for i, _ in me.namespaces} | {i for i, _ in me.projects}:
        raise HTTPException(404, "instance introuvable")
    project_id = (await project_row(me, instance, project))["id"] if project and instance else None
    decisions = await scope_db.decisions_for(state["db"], instance, project_id)
    rows = {(r["target"], r["target_id"], r["instance"], r["project_id"]): r for r in await state["db"].fetch(
        "SELECT target, target_id, instance, project_id, author, updated_at FROM scope_decisions")}
    eff = effective(decisions, instance, project_id)
    here = "projet" if project_id else "instance" if instance else "organisation"
    out = []
    targets = [(Target.CHECK, c.id) for c in CHECKS] + [(Target.ACTIVITY, a) for a in ACTIVITIES]
    for target, target_id in targets:
        d = eff.get((target, target_id))
        level = None if d is None else "projet" if d.project_id else "instance" if d.instance else "organisation"
        meta = rows.get((target.value, target_id, d.instance, d.project_id)) if d else None
        out.append({"target": target, "target_id": target_id, "decision": d.decision if d else "retained",
                    "reason": d.reason if d else None, "level": level or "défaut", "inherited": level not in (None, here),
                    "author": meta["author"] if meta else None, "updated_at": meta["updated_at"] if meta else None})
    return out


@api.put("/scope")
async def put_scope(body: ScopeRequest, me: Me) -> dict:
    """Retain or exclude several targets at once (the bulk decision after filtering)."""
    project_id = await scope_target(me, body.instance, body.project)
    known = {("check", c.id) for c in CHECKS} | {("activity", a) for a in ACTIVITIES}
    if unknown := [i.target_id for i in body.items if (i.target, i.target_id) not in known]:
        raise HTTPException(422, f"cible inconnue : {', '.join(unknown[:5])}")
    where = f"{body.instance}:{body.project}" if body.project else body.instance or "organisation"
    async with state["db"].acquire() as conn, conn.transaction():
        for i in body.items:
            d = ScopeDecision(target=i.target, target_id=i.target_id, decision=i.decision, reason=i.reason, instance=body.instance, project_id=project_id)
            before = await scope_db.put(conn, d, me.username)
            await conn.execute("INSERT INTO audit_log (actor, action, target, before, after) VALUES ($1, 'scope.put', $2, $3, $4)",
                               me.username, f"{where}/{i.target}:{i.target_id}", before, i.model_dump())
    await after_scope_change(body.instance, project_id)
    return {"updated": len(body.items)}


@api.put("/scope/{target_id}")
async def put_one(target_id: str, body: ScopeItem, me: Me, instance: str | None = None, project: str | None = None) -> dict:
    if body.target_id != target_id:
        raise HTTPException(422, "l'identifiant de l'URL et celui du corps diffèrent")
    return await put_scope(ScopeRequest(instance=instance, project=project, items=[body]), me)


@api.delete("/scope/{target_id}", status_code=204)
async def delete_scope(target_id: str, me: Me, target: Literal["check", "activity"] = "check",
                       instance: str | None = None, project: str | None = None) -> None:
    """Withdraw the decision at this level: the inherited one applies again."""
    project_id = await scope_target(me, instance, project)
    async with state["db"].acquire() as conn, conn.transaction():
        before = await scope_db.remove(conn, target, target_id, instance, project_id)
        if before is None:
            raise HTTPException(404, "aucune décision à ce niveau")
        await conn.execute("INSERT INTO audit_log (actor, action, target, before) VALUES ($1, 'scope.delete', $2, $3)",
                           me.username, f"{f'{instance}:{project}' if project else instance or 'organisation'}/{target}:{target_id}", before)
    await after_scope_change(instance, project_id)


# Before the API router: its /projects/{instance}/{path:path} would otherwise swallow .../fixes.
app.include_router(fixit_routes.router(state, current, audit, project_row))
app.include_router(api)
app.include_router(dt_routes.router(state, current, scoped))
app.include_router(admin_routes.router(state, current, audit))
app.include_router(cert_routes.router(state, current, audit, scoped))
