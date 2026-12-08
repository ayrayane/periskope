"""KEV, EPSS and CERT-FR alerts, from the official sites or an internal mirror: read each night, a table replaced only by a feed that parsed."""
from __future__ import annotations

import csv
import gzip
import io
import json
import os
import ssl
from datetime import UTC, date, datetime, timedelta
from typing import Any

import asyncpg
import certifi
import httpx
import structlog
from periskope_core.settings import env
from periskope_db import settings as hot

log = structlog.get_logger()


class FeedError(ValueError):
    """A feed that cannot be used, said in words safe to show (no address)."""


def parse_kev(raw: bytes) -> tuple[list[tuple[str, date | None, date | None, bool]], str | None]:
    """CISA's known_exploited_vulnerabilities.json: (cve, added, due, ransomware) rows and the catalogue version."""
    doc = json.loads(raw)
    day = lambda v: date.fromisoformat(v) if v else None
    rows = [(v["cveID"].strip().upper(), day(v.get("dateAdded")), day(v.get("dueDate")), v.get("knownRansomwareCampaignUse") == "Known")
            for v in doc["vulnerabilities"]]
    return rows, doc.get("catalogVersion")


def parse_epss(raw: bytes) -> tuple[list[tuple[str, float, float]], str | None]:
    """FIRST's epss_scores-current.csv, gzipped or not: (cve, score, percentile) rows and the score date of its comment line."""
    text = (gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw).decode()
    published = None
    if text.startswith("#"):
        first, text = text.split("\n", 1)
        published = dict(p.split(":", 1) for p in first.lstrip("#").split(",") if ":" in p).get("score_date")
    return [(r["cve"].strip().upper(), float(r["epss"]), float(r["percentile"])) for r in csv.DictReader(io.StringIO(text))], published


def parse_certfr(raw: bytes) -> tuple[list[tuple[str, str, str | None, date | None]], str | None]:
    """CERT-FR alerts (active exploitation) as the mirror gathers them: a JSON list of CERT-FR documents, or {"items": [...]}, each in
    CERT-FR's own JSON (reference, title, cves as names or {"name"}, revisions with revision_date). One row per CVE: its earliest alert."""
    doc = json.loads(raw)
    items = (doc.get("items") or doc.get("alerts") or []) if isinstance(doc, dict) else doc
    day = lambda v: date.fromisoformat(str(v)[:10]) if v else None
    rows: dict[str, tuple[str, str, str | None, date | None]] = {}
    for a in items:
        reference = a.get("reference") or a.get("ref")
        published = day(a.get("date") or min((r.get("revision_date") for r in a.get("revisions") or [] if r.get("revision_date")), default=None))
        for c in a.get("cves") or []:
            cve = (c if isinstance(c, str) else c.get("name") or "").strip().upper()
            if cve.startswith("CVE-") and reference and (cve not in rows or (published and (rows[cve][3] is None or published < rows[cve][3]))):
                rows[cve] = (cve, reference, a.get("title"), published)
    latest = max((r[3] for r in rows.values() if r[3]), default=None)
    return list(rows.values()), latest.isoformat() if latest else None


FEEDS: dict[str, Any] = {
    "kev": ("KEV_URL", parse_kev, "vuln_kev", ["cve", "date_added", "due_date", "ransomware"]),
    "epss": ("EPSS_URL", parse_epss, "vuln_epss", ["cve", "score", "percentile"]),
    "certfr": ("CERTFR_URL", parse_certfr, "vuln_certfr", ["cve", "reference", "title", "published"]),
}


async def epss_peak(conn: asyncpg.Connection, threshold: float) -> None:
    """Each CVE's highest EPSS of about the last 30 days, and since when it is at or above the threshold. A CVE already above it when
    first seen crossed it at an unknown date (-infinity): its deadline keeps running from its detection.
    shortcut: a peak older than 30 days falls back to today's score, not to the second highest of the window; a daily history would."""
    await conn.execute(
        "INSERT INTO vuln_epss_peak (cve, score, seen_on, above_since) SELECT cve, score, current_date,"
        " CASE WHEN score >= $1 THEN '-infinity'::date END FROM vuln_epss"
        " ON CONFLICT (cve) DO UPDATE SET score = excluded.score, seen_on = current_date"
        " WHERE excluded.score >= vuln_epss_peak.score OR vuln_epss_peak.seen_on < current_date - 30", threshold)
    await conn.execute("DELETE FROM vuln_epss_peak p WHERE NOT EXISTS (SELECT 1 FROM vuln_epss e WHERE e.cve = p.cve)")
    await conn.execute(
        "UPDATE vuln_epss_peak SET above_since = CASE WHEN score >= $1 THEN coalesce(above_since, current_date) END"
        " WHERE (score >= $1) <> (above_since IS NOT NULL)", threshold)


# A dated archive (a pipeline drops one file a day in Nexus): {date} is tried from today back, a missing day is skipped.
DAYS_BACK = 7


async def fetch(client: httpx.AsyncClient, url: str) -> tuple[bytes, str]:
    """The feed's content and the URL it came from; with {date}, the most recent day that exists."""
    if "{date}" not in url:
        resp = await client.get(url)
        resp.raise_for_status()
        return resp.content, url
    today = datetime.now(UTC).date()
    for back in range(DAYS_BACK):
        dated = url.replace("{date}", (today - timedelta(days=back)).isoformat())
        resp = await client.get(dated)
        if resp.status_code != 404:
            resp.raise_for_status()
            return resp.content, dated
    raise FeedError(f"aucun fichier sur les {DAYS_BACK} derniers jours")


def trust() -> ssl.SSLContext:
    """Public authorities and the platform's private CA together: the official sites and an internal Nexus both verify.
    (httpx would otherwise take SSL_CERT_FILE, the private CA alone, and refuse every public certificate.)"""
    ctx = ssl.create_default_context(cafile=certifi.where())
    if (private := os.environ.get("SSL_CERT_FILE")) and os.path.exists(private):
        ctx.load_verify_locations(cafile=private)
    return ctx


async def refresh(db: asyncpg.Pool) -> None:
    """Each configured feed; one that fails keeps yesterday's table and records why."""
    # The feeds' own proxy, if any: GitLab and Keycloak calls never go through it.
    proxy = env("FEEDS_PROXY", "") or None
    async with httpx.AsyncClient(timeout=httpx.Timeout(120, connect=10), follow_redirects=True, proxy=proxy, verify=trust()) as client:
        for name, (var, parse, table, columns) in FEEDS.items():
            url = env(var, "")
            if not url:
                continue
            try:
                content, source = await fetch(client, url)
                rows, published = parse(content)
                if not rows:
                    raise FeedError("flux vide")
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
                # Shown to every user: the reason, never the address (httpx messages carry the internal URL).
                # A transport error names the cause (certificate, DNS, timeout), never the URL; an HTTP error would carry it.
                reason = (str(e) if isinstance(e, FeedError) else f"HTTP {e.response.status_code}" if isinstance(e, httpx.HTTPStatusError)
                          else f"{type(e).__name__}: {e}"[:200] if isinstance(e, httpx.TransportError) else type(e).__name__)
                log.warning("feed_failed", feed=name, error=reason)
                await db.execute(
                    "INSERT INTO vuln_feeds (name, url, error) VALUES ($1, $2, $3) ON CONFLICT (name) DO UPDATE SET url = $2, error = $3",
                    name, url, reason)
                continue
            # Duplicates would break the primary key: the last line of a CVE wins.
            rows = list({r[0]: r for r in rows}.values())
            async with db.acquire() as conn, conn.transaction():
                await conn.execute(f"TRUNCATE {table}")
                await conn.copy_records_to_table(table, records=rows, columns=columns)
                if name == "epss":
                    await epss_peak(conn, (await hot.load(conn)).epss_high_pct / 100)
                await conn.execute(
                    "INSERT INTO vuln_feeds (name, url, fetched_at, rows, published, error) VALUES ($1, $2, now(), $3, $4, NULL)"
                    " ON CONFLICT (name) DO UPDATE SET url = $2, fetched_at = now(), rows = $3, published = $4, error = NULL",
                    name, source, len(rows), published)
            log.info("feed_refreshed", feed=name, rows=len(rows), published=published)
