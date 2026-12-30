"""The scheduler's loop: a task that fails does not stop the others, and the replica that works keeps its lock."""
import asyncio
import os

import pytest
from arq import create_pool
from arq.connections import RedisSettings
from periskope_db import connect
from periskope_db.settings import Settings
from periskope_scheduler import app as scheduler


class Stop(Exception):
    pass


@pytest.fixture
async def loop(database_url, monkeypatch):
    """One turn of cron_loop, every task due; what each one did."""
    done = []
    scheduler.state.update(db=await connect(database_url), instances={},
                           arq=await create_pool(RedisSettings.from_dsn(os.environ.get("PERISKOPE_TEST_VALKEY_URL", "redis://localhost:56379"))))

    async def settings(_):
        return Settings(sync_at="00:00", catch_up_at="00:00", rollup_at="00:00", feeds_at="00:00")

    async def forget():
        if keys := [k async for k in scheduler.state["arq"].scan_iter("scheduler:*")]:
            await scheduler.state["arq"].delete(*keys)

    async def turn():
        await forget()
        with pytest.raises(Stop):
            await scheduler.cron_loop()
        return done

    async def stop(_):
        raise Stop
    monkeypatch.setattr(scheduler.hot, "load", settings)
    monkeypatch.setattr(scheduler.asyncio, "sleep", stop)
    for name in scheduler.TASKS:
        async def task(name=name):
            done.append(name)
        monkeypatch.setattr(scheduler, name, task)
    yield turn
    await forget()
    await scheduler.state["arq"].aclose()
    await scheduler.state["db"].close()


async def test_a_feed_that_cannot_be_read_does_not_stop_the_night(loop, monkeypatch):
    async def broken():
        raise AttributeError("a feed in another shape")
    monkeypatch.setattr(scheduler, "vuln_feeds", broken)
    assert await loop() == ["sync_projects", "catch_up", "rollup_history"]
    # Not marked done: the next turn tries it again.
    left = [k async for k in scheduler.state["arq"].scan_iter("scheduler:done:*")]
    assert len(left) == 3 and not [k for k in left if b"vuln_feeds" in k]


async def test_a_long_task_keeps_the_lock(database_url, monkeypatch):
    redis = await create_pool(RedisSettings.from_dsn(os.environ.get("PERISKOPE_TEST_VALKEY_URL", "redis://localhost:56379")))
    scheduler.state["arq"] = redis
    monkeypatch.setattr(scheduler, "LOCK_TTL_S", 1)
    held = lambda: redis.pttl(scheduler.LOCK_KEY)
    await redis.set(scheduler.LOCK_KEY, scheduler.replica(), ex=1)
    keeper = asyncio.create_task(scheduler.hold_lock())
    await asyncio.sleep(1.6)
    assert await held() > 0
    # Another replica's lock is left alone.
    await redis.set(scheduler.LOCK_KEY, "another", ex=1)
    await asyncio.sleep(1.3)
    assert await redis.get(scheduler.LOCK_KEY) is None
    keeper.cancel()
    await redis.aclose()
