"""What runs of a project, as the scheduler read it from Argo CD: each application's current journal entry and the verified signature
of every image digest it runs."""
from __future__ import annotations

import json
from typing import Any

import asyncpg


async def deployed(db: asyncpg.Pool | asyncpg.Connection, project_id: int) -> list[dict[str, Any]]:
    rows = await db.fetch(
        "SELECT d.app, d.revision, d.images, d.deployed_at, d.actor, d.automated, d.env, d.sync_status, d.health, d.phase,"
        # Each digest it runs that already ran in a test application of the project, deployed there before it reached this one.
        " (SELECT coalesce(jsonb_agg(DISTINCT i->>'digest'), '[]') FROM jsonb_array_elements(d.images) i WHERE EXISTS ("
        "   SELECT 1 FROM deployments t, jsonb_array_elements(t.images) ti WHERE t.project_id = d.project_id AND t.env = 'test'"
        "   AND ti->>'digest' = i->>'digest' AND t.deployed_at <= d.deployed_at)) AS tested,"
        " (SELECT count(*) FROM deployments h WHERE h.app = d.app) AS entries,"
        " (SELECT coalesce(jsonb_agg(jsonb_build_object('image', i->>'image', 'digest', i->>'digest', 'verified', coalesce(s.verified, false),"
        "   'key_id', s.key_id, 'detail', coalesce(s.detail, 'signature pas encore vérifiée'))), '[]')"
        "  FROM jsonb_array_elements(d.images) i LEFT JOIN oci_signatures s ON s.image = i->>'image' AND s.digest = i->>'digest') AS signatures"
        " FROM deployments d WHERE d.project_id = $1 AND d.current ORDER BY d.app", project_id)
    load = lambda v: json.loads(v) if isinstance(v, str) else v
    return [{**dict(r), "images": load(r["images"]), "signatures": load(r["signatures"]), "tested": load(r["tested"])} for r in rows]


async def storage(db: asyncpg.Pool | asyncpg.Connection, project_id: int) -> list[dict[str, Any]]:
    """The Harbor projects that hold what the project runs, and every Nexus repository of releases, as the scheduler last read them."""
    rows = await db.fetch(
        "SELECT r.kind, r.host, r.name, r.immutable, r.audit, r.detail FROM registry_policies r WHERE r.kind = 'nexus' OR EXISTS ("
        " SELECT 1 FROM deployments d, jsonb_array_elements(d.images) i WHERE d.project_id = $1 AND d.current"
        " AND i->>'image' LIKE r.host || '/' || r.name || '/%') ORDER BY r.kind, r.host, r.name", project_id)
    return [dict(r) for r in rows]
