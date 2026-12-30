"""Spreadsheets: a query streamed as a CSV file a French Excel opens as it is."""
from __future__ import annotations

import csv
import io
import math
import re
from collections.abc import AsyncIterator, Callable, Iterable
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

import asyncpg
from fastapi.responses import StreamingResponse
from periskope_core.settings import env


def cell(value: Any) -> str:
    """CSV cell safe to open in a spreadsheet: no formula injection from GitLab-controlled text."""
    text = "" if value is None else str(value)
    return "'" + text if text.lstrip(" ")[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def zone() -> str:
    """The time zone the screens use; a header that gives hours names it."""
    return env("TIMEZONE", "Europe/Paris")


def when(at: datetime | None) -> str | None:
    """A date and hour a spreadsheet reads as such."""
    return at.astimezone(ZoneInfo(zone())).strftime("%Y-%m-%d %H:%M") if at else None


def day(at: datetime | None) -> str | None:
    return at.astimezone(ZoneInfo(zone())).strftime("%Y-%m-%d") if at else None


def whole(x: float | None) -> int | None:
    """Rounded as the screens do (Python rounds 12.5 to 12): « 56.3 » reads as text, or a date, in a French spreadsheet."""
    return None if x is None else math.floor(x + 0.5)


def table(db: asyncpg.Pool, sql: str, params: list, name: str, header: list[str], lines: Callable[[asyncpg.Record], Iterable[list]]) -> StreamingResponse:
    """The rows of `sql` as a file, `lines` giving those of the file for each one."""
    async def chunks() -> AsyncIterator[str]:
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")

        def flush() -> str:
            text = buf.getvalue()
            buf.seek(0)
            buf.truncate()
            return text
        buf.write("\ufeff")  # Excel reads UTF-8 only with a BOM
        w.writerow(header)
        yield flush()
        # A server-side cursor: the whole scope never sits in memory at once.
        async with db.acquire() as conn, conn.transaction():
            n = 0
            async for r in conn.cursor(sql, *params, prefetch=200):
                n += 1
                w.writerows([cell(x) for x in line] for line in lines(r))
                # A chunk per 200 rows, not one per row: the response is then several times faster.
                if n % 200 == 0:
                    yield flush()
        yield flush()
    # Query text never reaches the header as is.
    return StreamingResponse(chunks(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{re.sub(r"[^A-Za-z0-9._-]", "_", name)}.csv"'})
