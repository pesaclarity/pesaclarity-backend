"""Group sync served by the backend (decision 0035): the scenarios of the Worker's tests
(``sync/test/unit.test.ts`` and ``e2e.test.ts``), plus what several instances add.

Each end-to-end test runs on SQLite with the in-memory blob store. With
``NGOME_TEST_DATABASE_URL`` set to an empty Postgres database it runs on Postgres as well
(marked ``postgres``, which is what ``tool/check`` selects): there the schema comes from the
migrations and batches go to the Postgres blob store, or to MinIO when
``NGOME_TEST_S3_ENDPOINT_URL`` is set too. The tests of several instances at once need
Postgres. Every key, licence and batch here is made up.
"""

import asyncio
import base64
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import stat
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from pydantic import ValidationError
from sqlalchemy import delete, func, inspect, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ngome.api.app import create_app
from ngome.auth import retention
from ngome.core.config import Settings, get_settings
from ngome.core.ed25519 import is_small_order
from ngome.db.migrate import upgrade_to_head
from ngome.db.models import Base
from ngome.db.session import create_engine, create_sessionmaker
from ngome.groupsync import licence as licences
from ngome.groupsync import repair, service
from ngome.groupsync.licence import Ed25519LicenceVerifier, LicenceResult
from ngome.groupsync.models import (
    SyncBatch,
    SyncLicence,
    SyncMember,
    SyncNonce,
    SyncPendingBlob,
    SyncSpace,
)
from ngome.groupsync.protocol import (
    CLOCK_WINDOW_MS,
    FIRST_CURSOR_FLOOR,
    FIRST_CURSOR_SPREAD,
    MAX_BATCH_BYTES,
    MAX_MEMBERS,
    PULL_MAX_BATCHES,
    SIZE_STEPS,
    SignedParts,
    b64url,
    check_signature,
    from_b64url,
    is_key,
    is_padded_size,
    padded_size,
    verify_ed25519,
)
from ngome.groupsync.ratelimit import RateLimiter
from ngome.groupsync.retention import MIN_KEEP_MS, BatchRow, expired_batches
from ngome.vault.models import BlobDeletion
from ngome.vault.storage import BlobNotFoundError, BlobStore
from tests.conftest import MemoryBlobStore, make_settings
from tests.sync_client import (
    DAY_MS,
    Member,
    Result,
    call,
    licence,
    new_licence_seed,
    new_member,
    padded,
    random_id,
    sign,
)

ALEMBIC_INI = Path(__file__).resolve().parents[1] / "alembic.ini"
POSTGRES_URL = os.environ.get("NGOME_TEST_DATABASE_URL")
S3_ENDPOINT = os.environ.get("NGOME_TEST_S3_ENDPOINT_URL")
S3_SETTINGS: dict[str, object] = {
    "vault_blob_store": "s3",
    "vault_s3_bucket": os.environ.get("NGOME_TEST_S3_BUCKET", "ngome-test"),
    "vault_s3_endpoint_url": S3_ENDPOINT,
    "vault_s3_region": "us-east-1",
    "vault_s3_access_key_id": os.environ.get("NGOME_TEST_S3_ACCESS_KEY_ID", "ngome-dev"),
    "vault_s3_secret_access_key": os.environ.get(
        "NGOME_TEST_S3_SECRET_ACCESS_KEY", "ngome-dev-only-secret"
    ),
    "vault_s3_addressing_style": "path",
}

needs_postgres = pytest.mark.skipif(
    POSTGRES_URL is None, reason="set NGOME_TEST_DATABASE_URL to an empty Postgres database"
)
needs_s3 = pytest.mark.skipif(
    S3_ENDPOINT is None, reason="set NGOME_TEST_S3_ENDPOINT_URL to test against MinIO or S3"
)
ON_POSTGRES = pytest.param("postgres", marks=[pytest.mark.postgres, needs_postgres])
# Every end-to-end test runs on SQLite, and on Postgres too when there is one.
BACKENDS = ["sqlite", ON_POSTGRES] if POSTGRES_URL else ["sqlite"]
# For what only row locks can show: several instances changing one space at once.
postgres_only = pytest.mark.parametrize("make_sync", [ON_POSTGRES], indirect=True)
# Tests that send many bodies at once from one address are about something else than the few
# places for slow bodies, which have tests of their own. On a machine busy enough to take a
# second over reading a body, those places would run out and fail them.
MANY_AT_ONCE: dict[str, object] = {
    "group_sync_bodies_per_address": 1000,
    "group_sync_bodies_per_instance": 1000,
}


# ---------------------------------------------------------------- unit (unit.test.ts)


def test_base64url_round_trip() -> None:
    data = os.urandom(33)
    assert from_b64url(b64url(data)) == data
    assert "=" not in b64url(data)
    for bad in ("a", "ab=d", "ab+d", "ab/d", "a b"):
        with pytest.raises(ValueError, match="base64url"):
            from_b64url(bad)


def test_size_steps() -> None:
    assert list(SIZE_STEPS) == [1024 * 2**i for i in range(11)]
    assert padded_size(1) == 1024
    assert padded_size(1025) == 2048
    assert padded_size(1024 * 1024) == 1024 * 1024
    assert padded_size(1024 * 1024 + 1) is None
    assert is_padded_size(4096)
    assert not is_padded_size(4097)
    assert not is_padded_size(0)


def _parts(signed: dict[str, str], **changes: str) -> SignedParts:
    values = {
        "key": signed["x-pc-key"],
        "time": signed["x-pc-time"],
        "nonce": signed["x-pc-nonce"],
        "sig": signed["x-pc-sig"],
        **changes,
    }
    return SignedParts(**values)


def test_signature_good_forged_changed_body_old_clock() -> None:
    member, other = new_member(), new_member()
    body = b"{}"
    now = service.wall_clock_ms()
    signed = sign(member, "POST", "/v1/spaces/x", body, now)
    parts = _parts(signed)
    assert check_signature(parts, "POST", "/v1/spaces/x", body, now) is None
    assert check_signature(parts, "post", "/v1/spaces/x", body, now) is None
    forged = _parts(signed, key=other.key)
    assert check_signature(forged, "POST", "/v1/spaces/x", body, now) == "signature"
    assert check_signature(parts, "POST", "/v1/spaces/y", body, now) == "signature"
    assert check_signature(parts, "PUT", "/v1/spaces/x", body, now) == "signature"
    assert check_signature(parts, "POST", "/v1/spaces/x", b"\x01", now) == "signature"
    assert check_signature(parts, "POST", "/v1/spaces/x", body, now + 6 * 60_000) == "clock"
    assert check_signature(parts, "POST", "/v1/spaces/x", body, now - 6 * 60_000) == "clock"
    # Inside the window, to the millisecond.
    assert check_signature(parts, "POST", "/v1/spaces/x", body, now + CLOCK_WINDOW_MS) is None
    for broken in (
        _parts(signed, key="short"),
        _parts(signed, time="soon"),
        _parts(signed, time="1" * 17),
        _parts(signed, nonce="tiny"),
        _parts(signed, sig=""),
    ):
        assert check_signature(broken, "POST", "/v1/spaces/x", body, now) == "malformed"
    assert check_signature(_parts(signed, sig="!!"), "POST", "/v1/spaces/x", body, now) == (
        "signature"
    )


# The key a licence's digest is made with in these tests: made up, like every key here.
DIGEST_KEY = b"test-digest-key-" + b"z" * 32


def _verifier(public_key: str | None) -> Ed25519LicenceVerifier:
    return Ed25519LicenceVerifier(public_key, digest_key=DIGEST_KEY)


def _digest(token: str) -> bytes:
    """What the server keeps of a licence: HMAC-SHA256 over its signed part."""
    signed = token.rsplit(".", 1)[0].encode()
    return hmac.new(DIGEST_KEY, b"sync-licence\x1f" + signed, hashlib.sha256).digest()


def test_licence_verifier() -> None:
    seed = new_licence_seed()
    verifier = _verifier(licences.public_key_of(seed))
    now = service.wall_clock_ms()
    good = licence(seed, now_ms=now, expires_ms=now + 1000)
    assert verifier.verify(good, now) == LicenceResult(valid_until=now + 1000, digest=_digest(good))
    assert verifier.verify(good, now + 2000) == LicenceResult(why="expired")
    business = licence(seed, now_ms=now, expires_ms=now + 1000, features=("business",))
    assert verifier.verify(business, now) == LicenceResult(why="feature")
    forged = good[:-4] + ("BBBB" if good.endswith("AAAA") else "AAAA")
    assert verifier.verify(forged, now) == LicenceResult(why="signature")
    other = licence(new_licence_seed(), now_ms=now, expires_ms=now + 1000)
    assert verifier.verify(other, now) == LicenceResult(why="signature")
    # No key configured: every licence is refused.
    assert _verifier("").verify(good, now) == LicenceResult(why="no_key")
    assert _verifier(None).verify(good, now) == LicenceResult(why="no_key")
    for nonsense in ("nonsense", "", None, 5, "pclic.2.a.b", "a.b.c.d", good + "." + "x" * 4096):
        assert verifier.verify(nonsense, now) == LicenceResult(why="malformed")


def test_licence_payload_must_be_what_is_planned() -> None:
    seed = new_licence_seed()
    verifier = _verifier(licences.public_key_of(seed))
    now = service.wall_clock_ms()

    def signed(payload: bytes) -> str:
        text = f"pclic.1.{b64url(payload)}"
        return f"{text}.{b64url(Ed25519PrivateKey.from_private_bytes(seed).sign(text.encode()))}"

    for payload in (
        b"not json",
        b"[]",
        b'{"v":2,"exp":9999999999999,"features":["group-sync"]}',
        b'{"v":1,"exp":"9999999999999","features":["group-sync"]}',
        b'{"v":1,"exp":true,"features":["group-sync"]}',
        b'{"v":1,"exp":NaN,"features":["group-sync"]}',
        b'{"v":1,"exp":1.5,"features":["group-sync"]}',
    ):
        assert verifier.verify(signed(payload), now) == LicenceResult(why="malformed"), payload
    no_feature = b'{"v":1,"exp":9999999999999,"features":"group-sync"}'
    assert verifier.verify(signed(no_feature), now) == LicenceResult(why="feature")


def test_retention_keeps_batches_until_read_by_everyone_and_90_days_old() -> None:
    now = 1_000 * MIN_KEEP_MS
    old = now - MIN_KEEP_MS - 1
    batches = [
        BatchRow(cursor=1, id="a", author="A", recipient=None, at=old),
        BatchRow(cursor=2, id="b", author="A", recipient="B", at=old),
        BatchRow(cursor=3, id="c", author="A", recipient="C", at=old),
        BatchRow(cursor=4, id="d", author="A", recipient=None, at=now - 1000),
        BatchRow(cursor=5, id="e", author="B", recipient="Gone", at=old),
    ]
    acked = {"A": 0, "B": 4, "C": 1}
    gone = [b.id for b in expired_batches(batches, acked, now)]
    # a: B and C pulled past 1; b: B pulled past; c: C has not; d: too new; e: recipient removed
    assert gone == ["a", "b", "e"]


def test_rate_limiter_refills_over_time() -> None:
    limiter = RateLimiter(2, 60)
    assert limiter.take("k", 0)
    assert limiter.take("k", 0)
    assert not limiter.take("k", 0)
    assert limiter.take("k", 1000)
    assert limiter.take("other", 0)


def test_rate_limiter_forgets_the_quietest_key_when_full() -> None:
    limiter = RateLimiter(1, 1, max_keys=2)
    assert limiter.take("a", 0)
    assert limiter.take("b", 0)
    assert not limiter.take("b", 0)
    assert limiter.take("c", 0)  # "a" goes, "b" keeps its empty bucket
    assert len(limiter) == 2
    assert not limiter.take("b", 0)


# ---------------------------------------------------------------- the harness


class Clock:
    """The server's clock, which a test can move."""

    def __init__(self) -> None:
        self.ms = service.wall_clock_ms()

    def __call__(self) -> int:
        return self.ms


@dataclass
class Sync:
    """One server instance and a client for it."""

    app: FastAPI
    client: httpx.AsyncClient
    clock: Clock
    seed: bytes

    @property
    def maker(self) -> async_sessionmaker[AsyncSession]:
        maker: async_sessionmaker[AsyncSession] = self.app.state.sessionmaker
        return maker

    @property
    def store(self) -> BlobStore:
        store: BlobStore = self.app.state.blob_store
        return store

    async def call(self, member: Member, method: str, path: str, **options: Any) -> Result:
        options.setdefault("time_ms", self.clock.ms)
        return await call(self.client, member, method, path, **options)

    def licence(self, lasts_ms: int = 365 * DAY_MS, **options: Any) -> str:
        return licence(
            self.seed, now_ms=self.clock.ms, expires_ms=self.clock.ms + lasts_ms, **options
        )

    async def new_space(self, owner: Member, lasts_ms: int = 365 * DAY_MS) -> str:
        space = random_id()
        made = await self.call(
            owner, "POST", f"/v1/spaces/{space}", body={"licence": self.licence(lasts_ms)}
        )
        assert made.status == 201, made.data
        return space

    async def add(self, owner: Member, space: str, member: Member) -> Result:
        return await self.call(owner, "PUT", f"/v1/spaces/{space}/members/{member.key}")

    async def push(
        self,
        member: Member,
        space: str,
        body: bytes,
        batch_id: str | None = None,
        to: str | None = None,
        **options: Any,
    ) -> Result:
        headers = {"x-pc-batch": batch_id or random_id(), **({"x-pc-to": to} if to else {})}
        return await self.call(
            member, "POST", f"/v1/spaces/{space}/batches", body=body, headers=headers, **options
        )

    async def pull(self, member: Member, space: str, since: int = 0) -> Result:
        return await self.call(member, "GET", f"/v1/spaces/{space}/batches?since={since}")

    async def first(self, space: str) -> int:
        """Where the space's cursors start: a random number, new each time it is made. Its
        first batch gets this plus one."""
        async with self.maker() as session:
            first = await session.scalar(
                select(SyncSpace.first_cursor).where(SyncSpace.id == space)
            )
        assert first is not None
        return first

    async def count(self, table: type[Base], *where: Any) -> int:
        async with self.maker() as session:
            total = await session.scalar(select(func.count()).select_from(table).where(*where))
        return total or 0

    async def rows(self, space: str) -> dict[str, int]:
        """How many rows each sync table holds for ``space``."""
        return {
            "spaces": await self.count(SyncSpace, SyncSpace.id == space),
            "members": await self.count(SyncMember, SyncMember.space_id == space),
            "batches": await self.count(SyncBatch, SyncBatch.space_id == space),
        }

    async def named(self, space: str) -> list[str]:
        """The sync tables with a row that names ``space`` anywhere in it."""
        found = []
        async with self.maker() as session:
            for table in Base.metadata.sorted_tables:
                if table.name.startswith("sync_"):
                    for row in await session.execute(select(table)):
                        if any(isinstance(value, str) and space in value for value in row):
                            found.append(table.name)
                            break
        return found

    async def object_keys(self, space: str) -> list[str]:
        """Where each of the space's batches is stored, in cursor order."""
        async with self.maker() as session:
            return list(
                await session.scalars(
                    select(SyncBatch.object_key)
                    .where(SyncBatch.space_id == space)
                    .order_by(SyncBatch.cursor)
                )
            )

    async def stored(self, object_key: str) -> bytes | None:
        try:
            return b"".join([chunk async for chunk in await self.store.open(object_key)])
        except BlobNotFoundError:
            return None


MakeSync = Callable[..., Awaitable[Sync]]


def steps(result: Result, first: int) -> list[int]:
    """The cursors of a pull's batches, counted from the space's first cursor: its first
    batch is 1."""
    return [batch["cursor"] - first for batch in result.data["batches"]]


async def _wipe(app: FastAPI) -> None:
    """Leave a shared Postgres (and MinIO) as it was found: no sync rows, no sync objects."""
    store: BlobStore = app.state.blob_store
    async with app.state.sessionmaker() as session:
        keys = [
            *await session.scalars(select(SyncBatch.object_key)),
            *await session.scalars(select(SyncPendingBlob.object_key)),
            *await session.scalars(
                select(BlobDeletion.object_key).where(BlobDeletion.object_key.like("sync/%"))
            ),
        ]
        for key in keys:
            await store.delete(key)
        for table in (SyncBatch, SyncMember, SyncSpace, SyncLicence, SyncNonce, SyncPendingBlob):
            await session.execute(delete(table))
        await session.execute(delete(BlobDeletion).where(BlobDeletion.object_key.like("sync/%")))
        await session.commit()


@pytest.fixture(params=BACKENDS)
async def make_sync(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[MakeSync]:
    """Makes server instances on the backend under test. Instances made in one test share
    the database, the blob store, the licence key and the clock, as Cloud Run instances do."""
    backend: str = request.param
    seed = new_licence_seed()
    clock = Clock()
    shared_store = MemoryBlobStore()
    made: list[Sync] = []

    async def make(**overrides: object) -> Sync:
        values: dict[str, object] = {"licence_public_key": licences.public_key_of(seed)}
        if backend == "postgres":
            values["database_url"] = POSTGRES_URL
            if S3_ENDPOINT is not None:
                values.update(S3_SETTINGS)
        settings = make_settings(tmp_path, **{**values, **overrides})
        app = create_app(settings)
        if backend == "postgres":
            if not made:
                await upgrade_to_head(app.state.engine, ALEMBIC_INI)
                if S3_ENDPOINT is not None:
                    await _ensure_bucket(app.state.blob_store)
                await _wipe(app)
        else:
            app.state.blob_store = shared_store
            if not made:
                async with app.state.engine.begin() as connection:
                    await connection.run_sync(Base.metadata.create_all)
        app.state.group_sync.clock = clock
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        made.append(Sync(app=app, client=client, clock=clock, seed=seed))
        return made[-1]

    yield make
    for instance in made:
        await instance.client.aclose()
    if made and backend == "postgres":
        await _wipe(made[0].app)
    for instance in made:
        await instance.app.state.blob_store.aclose()
        await instance.app.state.engine.dispose()


async def _ensure_bucket(store: Any) -> None:
    s3 = await store._s3()
    bucket = S3_SETTINGS["vault_s3_bucket"]
    if bucket not in {b["Name"] for b in (await s3.list_buckets()).get("Buckets", [])}:
        await s3.create_bucket(Bucket=bucket)


@pytest.fixture
async def sync(make_sync: MakeSync) -> Sync:
    return await make_sync()


# ---------------------------------------------------------------- end to end (e2e.test.ts)


async def test_two_members_push_and_pull(sync: Sync) -> None:
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    # A space's cursors start at a random place, far from zero, and count up by one.
    start = await sync.first(space)
    assert FIRST_CURSOR_FLOOR <= start < FIRST_CURSOR_FLOOR + FIRST_CURSOR_SPREAD < 2**53
    added = await sync.add(owner, space, jane)
    assert (added.status, added.data) == (201, {"added": True, "cursor": start})

    batch_id = random_id()
    first = await sync.push(owner, space, padded(2048, 1), batch_id, jane.key)
    assert (first.status, first.data) == (201, {"cursor": start + 1, "duplicate": False})

    # Same id and bytes again: the same cursor, not a second batch.
    again = await sync.push(owner, space, padded(2048, 1), batch_id, jane.key)
    assert (again.status, again.data) == (200, {"cursor": start + 1, "duplicate": True})
    # Same id, other bytes: refused. So is the same id from someone else.
    taken = await sync.push(owner, space, padded(2048, 2), batch_id, jane.key)
    assert (taken.status, taken.error) == (409, "batch_id_taken")
    assert (await sync.push(jane, space, padded(2048, 1), batch_id)).error == "batch_id_taken"
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 1

    assert (await sync.push(jane, space, padded(1024, 3))).status == 201

    janes = await sync.pull(jane, space)
    assert janes.status == 200
    assert len(janes.data["batches"]) == 1
    got = janes.data["batches"][0]
    assert got["id"] == batch_id
    assert got["from"] == owner.key
    assert got["cursor"] == start + 1
    assert got["at"] == sync.clock.ms
    assert from_b64url(got["data"]) == padded(2048, 1)
    assert (janes.data["next"], janes.data["more"]) == (start + 2, False)
    assert janes.data["readOnly"] is False
    assert janes.data["missed"] is False

    owners = await sync.pull(owner, space)
    assert [b["from"] for b in owners.data["batches"]] == [jane.key]
    assert from_b64url(owners.data["batches"][0]["data"]) == padded(1024, 3)
    # Nothing new after the cursor.
    after = await sync.pull(owner, space, owners.data["next"])
    assert (after.data["batches"], after.data["next"]) == ([], start + 2)

    # Unpadded sizes are refused.
    unpadded = await sync.push(jane, space, bytes(1000))
    assert (unpadded.status, unpadded.error) == (400, "not_padded")

    status = await sync.call(jane, "GET", f"/v1/spaces/{space}")
    assert status.data == {
        "owner": owner.key,
        "members": [owner.key, jane.key],
        "validUntil": sync.clock.ms + 365 * DAY_MS,
        "readOnly": False,
        "cursor": start + 2,
    }


async def test_a_batch_goes_to_the_one_member_it_is_for_or_to_everyone(sync: Sync) -> None:
    owner, jane, otieno, stranger = new_member(), new_member(), new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    await sync.add(owner, space, otieno)
    start = await sync.first(space)

    first = await sync.push(owner, space, padded(1024, 1), to=jane.key)
    assert first.data["cursor"] == start + 1
    assert (await sync.push(owner, space, padded(1024, 2))).data["cursor"] == start + 2
    for bad in (stranger.key, "not-a-key"):
        refused = await sync.push(owner, space, padded(1024), to=bad)
        assert (refused.status, refused.error) == (400, "bad_recipient")
    for bad_id in ("short", "has space in it....", "x" * 65):
        refused = await sync.push(owner, space, padded(1024), batch_id=bad_id)
        assert (refused.status, refused.error) == (400, "bad_batch_id")

    assert steps(await sync.pull(jane, space), start) == [1, 2]
    assert steps(await sync.pull(otieno, space), start) == [2]
    # The sender is not handed their own batches back; the cursor still moves past them.
    mine = await sync.pull(owner, space)
    assert (mine.data["batches"], mine.data["next"]) == ([], start + 2)

    for bad_since in ("-1", "abc", "1.5", "9" * 17):
        path = f"/v1/spaces/{space}/batches?since={bad_since}"
        refused = await sync.call(jane, "GET", path)
        assert (refused.status, refused.error) == (400, "bad_cursor")
    # No cursor at all starts from the beginning.
    from_the_start = await sync.call(jane, "GET", f"/v1/spaces/{space}/batches")
    assert len(from_the_start.data["batches"]) == 2


async def test_forged_replayed_and_stale_requests_are_refused(sync: Sync) -> None:
    owner, mallory = new_member(), new_member()
    space = await sync.new_space(owner)
    pull_path = f"/v1/spaces/{space}/batches?since=0"

    # Mallory signs with her own key but claims the owner's.
    def claim_owner(signed: dict[str, str]) -> None:
        signed["x-pc-key"] = owner.key

    forged = await sync.call(mallory, "GET", pull_path, tamper=claim_owner)
    assert (forged.status, forged.error) == (401, "unauthorized")
    # No signature at all, or one made for another path or body.
    bare = await sync.client.get(pull_path)
    assert (bare.status_code, bare.json()) == (401, {"error": "unauthorized"})
    elsewhere = sign(owner, "GET", f"/v1/spaces/{space}/batches?since=1", b"", sync.clock.ms)
    moved = await sync.client.get(pull_path, headers=elsewhere)
    assert moved.json() == {"error": "unauthorized"}
    swapped = sign(owner, "POST", f"/v1/spaces/{space}/batches", padded(1024, 1), sync.clock.ms)
    changed = await sync.client.post(
        f"/v1/spaces/{space}/batches",
        content=padded(1024, 2),
        headers={**swapped, "x-pc-batch": random_id()},
    )
    assert changed.json() == {"error": "unauthorized"}

    # A non-member with a good signature.
    outsider = await sync.pull(mallory, space)
    assert (outsider.status, outsider.error) == (403, "not_member")

    # The same signed request twice.
    once = await sync.pull(owner, space)
    assert once.status == 200
    replay = await sync.call(owner, "GET", pull_path, reuse=once.signed)
    assert (replay.status, replay.error) == (401, "replay")
    # A nonce the space has seen is refused from another member too.
    jane = new_member()
    await sync.add(owner, space, jane)
    borrowed = await sync.call(jane, "GET", pull_path, nonce=once.signed["x-pc-nonce"])
    assert borrowed.error == "replay"

    # Ten minutes old, and ten minutes ahead.
    for skew in (-600_000, 600_000):
        stale = await sync.call(owner, "GET", pull_path, time_ms=sync.clock.ms + skew)
        assert (stale.status, stale.error) == (401, "clock")

    # Only the owner changes members.
    member = new_member()
    assert (await sync.add(owner, space, member)).status == 201
    not_owner = await sync.add(member, space, mallory)
    assert (not_owner.status, not_owner.error) == (403, "not_owner")
    assert (await sync.call(member, "DELETE", f"/v1/spaces/{space}")).error == "not_owner"

    # A space needs a licence signed with our key.
    fake = licence(new_licence_seed(), now_ms=sync.clock.ms, expires_ms=sync.clock.ms + DAY_MS)
    bad = await sync.call(owner, "POST", f"/v1/spaces/{random_id()}", body={"licence": fake})
    assert (bad.status, bad.error) == (402, "licence_signature")


async def test_a_copy_of_a_push_or_of_a_create_is_refused(sync: Sync) -> None:
    owner = new_member()
    space = random_id()
    licence_body = {"licence": sync.licence()}
    made = await sync.call(owner, "POST", f"/v1/spaces/{space}", body=licence_body)
    assert made.status == 201
    # A copy of the create (same body, same signature). While the space is there it is
    # refused because the space exists; once the space is gone, because it is a copy.
    path = f"/v1/spaces/{space}"
    again = await sync.call(owner, "POST", path, body=licence_body, reuse=made.signed)
    assert (again.status, again.error) == (409, "exists")
    assert (await sync.call(owner, "DELETE", path)).status == 200
    again = await sync.call(owner, "POST", path, body=licence_body, reuse=made.signed)
    assert (again.status, again.error) == (401, "replay")
    assert (await sync.call(owner, "POST", path, body=licence_body)).status == 201

    batch = padded(1024, 5)
    headers = {**sign(owner, "POST", f"/v1/spaces/{space}/batches", batch, sync.clock.ms)}
    headers["x-pc-batch"] = random_id()
    first = await sync.client.post(f"/v1/spaces/{space}/batches", content=batch, headers=headers)
    assert first.status_code == 201
    second = await sync.client.post(f"/v1/spaces/{space}/batches", content=batch, headers=headers)
    assert (second.status_code, second.json()) == (401, {"error": "replay"})
    # The same signed bytes under a new batch id would be a second batch: refused too.
    headers["x-pc-batch"] = random_id()
    third = await sync.client.post(f"/v1/spaces/{space}/batches", content=batch, headers=headers)
    assert third.json() == {"error": "replay"}
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 1
    assert await sync.count(SyncPendingBlob) == 0


async def test_a_removed_member_is_refused(sync: Sync) -> None:
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    assert (await sync.push(jane, space, padded(1024))).status == 201
    removed = await sync.call(owner, "DELETE", f"/v1/spaces/{space}/members/{jane.key}")
    assert (removed.status, removed.data) == (200, {"removed": True})
    for refused in (await sync.push(jane, space, padded(1024)), await sync.pull(jane, space)):
        assert (refused.status, refused.error) == (403, "not_member")
    # The owner cannot be removed.
    stays = await sync.call(owner, "DELETE", f"/v1/spaces/{space}/members/{owner.key}")
    assert (stays.status, stays.error) == (409, "owner_stays")
    # Removing someone who is not there changes nothing.
    assert (await sync.call(owner, "DELETE", f"/v1/spaces/{space}/members/{jane.key}")).data == {
        "removed": True
    }
    status = await sync.call(owner, "GET", f"/v1/spaces/{space}")
    assert status.data["members"] == [owner.key]


async def test_an_expired_licence_makes_the_space_read_only_and_renewal_opens_it(
    sync: Sync,
) -> None:
    owner, jane, late = new_member(), new_member(), new_member()
    space = await sync.new_space(owner, lasts_ms=3000)
    await sync.add(owner, space, jane)
    assert (await sync.push(owner, space, padded(1024))).status == 201
    sync.clock.ms += 3500

    refused = await sync.push(owner, space, padded(1024))
    assert (refused.status, refused.error) == (403, "read_only")
    pulled = await sync.pull(jane, space)
    assert pulled.status == 200
    assert len(pulled.data["batches"]) == 1
    assert pulled.data["readOnly"] is True
    assert (await sync.call(jane, "GET", f"/v1/spaces/{space}")).data["readOnly"] is True

    # No new members while read-only. A member who is already there changes nothing, so the
    # owner's phone, which sends its member list on every sync, still gets through.
    new_one = await sync.add(owner, space, late)
    assert (new_one.status, new_one.error) == (403, "read_only")
    known = await sync.add(owner, space, jane)
    assert (known.status, known.data) == (200, {"added": False})
    # The owner can always take someone out.
    gone = await sync.call(owner, "DELETE", f"/v1/spaces/{space}/members/{jane.key}")
    assert (gone.status, gone.data) == (200, {"removed": True})

    # An expired licence is not accepted as a renewal.
    still_old = await sync.call(
        owner, "PUT", f"/v1/spaces/{space}/licence", body={"licence": sync.licence(lasts_ms=-1)}
    )
    assert (still_old.status, still_old.error) == (402, "licence_expired")
    # Only the owner renews.
    assert (await sync.add(owner, space, late)).error == "read_only"
    renewed = await sync.call(
        owner, "PUT", f"/v1/spaces/{space}/licence", body={"licence": sync.licence(DAY_MS)}
    )
    assert (renewed.status, renewed.data) == (200, {"validUntil": sync.clock.ms + DAY_MS})
    assert (await sync.push(owner, space, padded(1024))).status == 201
    assert (await sync.add(owner, space, late)).status == 201
    not_owner = await sync.call(
        late, "PUT", f"/v1/spaces/{space}/licence", body={"licence": sync.licence(DAY_MS)}
    )
    assert (not_owner.status, not_owner.error) == (403, "not_owner")
    # A shorter licence never shortens what the space has.
    shorter = await sync.call(
        owner, "PUT", f"/v1/spaces/{space}/licence", body={"licence": sync.licence(DAY_MS // 2)}
    )
    assert shorter.data == {"validUntil": sync.clock.ms + DAY_MS}


async def test_deleting_a_space_removes_its_rows_and_its_objects(sync: Sync) -> None:
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    start = await sync.first(space)
    await sync.add(owner, space, jane)
    await sync.push(owner, space, padded(1024))
    await sync.push(owner, space, padded(4096))
    await sync.pull(jane, space)

    keys = await sync.object_keys(space)
    assert len(keys) == 2
    assert [len(await sync.stored(key) or b"") for key in keys] == [1024, 4096]
    assert await sync.named(space) == ["sync_spaces", "sync_batches", "sync_members"]

    not_owner = await sync.call(jane, "DELETE", f"/v1/spaces/{space}")
    assert (not_owner.status, not_owner.error) == (403, "not_owner")
    deleted = await sync.call(owner, "DELETE", f"/v1/spaces/{space}")
    assert (deleted.status, deleted.data) == (200, {"deleted": True})

    assert [await sync.stored(key) for key in keys] == [None, None]
    assert await sync.count(BlobDeletion, BlobDeletion.object_key.in_(keys)) == 0
    assert await sync.rows(space) == {"spaces": 0, "members": 0, "batches": 0}
    assert await sync.count(SyncPendingBlob) == 0
    # The nonces its requests used stay until they run out (a copy of an old request must
    # still be refused if the space is made again), but as digests: no row names the space.
    assert await sync.count(SyncNonce) == 6
    assert await sync.named(space) == []
    for member in (jane, owner):
        missing = await sync.pull(member, space)
        assert (missing.status, missing.error) == (404, "not_found")

    # The id can be used again from scratch: nothing of the old space is left to it.
    again = await sync.call(
        owner, "POST", f"/v1/spaces/{space}", body={"licence": sync.licence(DAY_MS)}
    )
    assert again.status == 201
    fresh = await sync.call(owner, "GET", f"/v1/spaces/{space}")
    assert fresh.data["members"] == [owner.key]
    # Its cursors start somewhere else, so one kept from the old space is not one of its own.
    assert fresh.data["cursor"] == await sync.first(space) != start


@pytest.mark.parametrize("make_sync", ["sqlite"], indirect=True)
async def test_objects_the_store_would_not_delete_stay_queued_for_the_purge(
    make_sync: MakeSync,
) -> None:
    sync = await make_sync()
    assert isinstance(sync.store, MemoryBlobStore)  # the fake, which can be told to fail
    owner = new_member()
    space = await sync.new_space(owner)
    await sync.push(owner, space, padded(1024))
    keys = await sync.object_keys(space)

    sync.store.fail_deletes = True
    deleted = await sync.call(owner, "DELETE", f"/v1/spaces/{space}")
    assert (deleted.status, deleted.data) == (200, {"deleted": True})
    # The rows are gone at once; the object waits in the deletion queue.
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 0
    assert await sync.count(BlobDeletion, BlobDeletion.object_key.in_(keys)) == 1

    sync.store.fail_deletes = False
    async with sync.maker() as session:
        assert await retention.sweep_all_deletions(session, sync.store) == (1, 0)
    assert await sync.stored(keys[0]) is None


async def test_pushes_are_rate_limited(sync: Sync) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    statuses = [(await sync.push(owner, space, padded(1024))).status for _ in range(31)]
    assert statuses == [201] * 30 + [429]
    limited = await sync.push(owner, space, padded(1024))
    assert (limited.status, limited.error) == (429, "rate_limited")
    # Pulls are not pushes; and a minute later pushes go through again.
    assert (await sync.pull(owner, space)).status == 200
    sync.clock.ms += 60_000
    assert (await sync.push(owner, space, padded(1024))).status == 201


async def test_requests_are_rate_limited_per_member_key(make_sync: MakeSync) -> None:
    sync = await make_sync(group_sync_key_requests_per_minute=5)
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)  # the owner's first request
    await sync.add(owner, space, jane)  # the second
    assert [(await sync.pull(owner, space)).status for _ in range(4)] == [200, 200, 200, 429]
    # Another member of the same space has their own allowance.
    assert (await sync.pull(jane, space)).status == 200
    # It refills as time passes: one request every twelve seconds at five a minute.
    sync.clock.ms += 12_000
    assert [(await sync.pull(owner, space)).status for _ in range(2)] == [200, 429]


async def test_requests_are_rate_limited_per_address(make_sync: MakeSync) -> None:
    sync = await make_sync(group_sync_address_requests_per_minute=6)
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    statuses = [(await sync.pull(owner, space)).status for _ in range(5)]
    assert statuses == [200] * 4 + [429]
    # Everyone at that address waits, signed or not, before anything is read.
    flooded = await sync.client.get(f"/v1/spaces/{space}")
    assert (flooded.status_code, flooded.json()) == (429, {"error": "rate_limited"})
    assert (await sync.pull(jane, space)).error == "rate_limited"
    # Another address is not held back. The address is the entry Cloud Run appends.
    path = f"/v1/spaces/{space}"
    elsewhere = await sync.call(jane, "GET", path, headers={"x-forwarded-for": "198.51.100.23"})
    assert elsewhere.status == 200
    # It is a key in memory only: no table has a column for it (see the schema test below).


async def test_only_padded_sizes_up_to_one_mebibyte_are_taken(make_sync: MakeSync) -> None:
    sync = await make_sync(group_sync_key_pushes_per_minute=100)
    owner = new_member()
    space = await sync.new_space(owner)
    for size in SIZE_STEPS:
        assert (await sync.push(owner, space, padded(size))).status == 201, size
    for size in (0, 1, 1000, 1023, 1025, 3072, MAX_BATCH_BYTES - 1, MAX_BATCH_BYTES + 1):
        refused = await sync.push(owner, space, padded(size))
        assert (refused.status, refused.error) == (400, "not_padded"), size
    too_large = await sync.push(owner, space, padded(2 * MAX_BATCH_BYTES))
    assert (too_large.status, too_large.error) == (413, "too_large")
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == len(SIZE_STEPS)


async def test_a_pull_comes_in_pages(make_sync: MakeSync) -> None:
    sync = await make_sync(
        group_sync_key_pushes_per_minute=500,
        group_sync_key_requests_per_minute=500,
        group_sync_address_requests_per_minute=1000,
    )
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    start = await sync.first(space)

    # By size: five batches of 1 MiB come four at a time.
    for fill in range(5):
        assert (await sync.push(owner, space, padded(MAX_BATCH_BYTES, fill))).status == 201
    first = await sync.pull(jane, space)
    assert steps(first, start) == [1, 2, 3, 4]
    assert (first.data["next"], first.data["more"]) == (start + 4, True)
    rest = await sync.pull(jane, space, first.data["next"])
    assert steps(rest, start) == [5]
    assert (rest.data["next"], rest.data["more"]) == (start + 5, False)

    # By count: at most 100 a pull.
    for _ in range(PULL_MAX_BATCHES + 1):
        assert (await sync.push(owner, space, padded(1024))).status == 201
    page = await sync.pull(jane, space, start + 5)
    assert len(page.data["batches"]) == PULL_MAX_BATCHES
    assert (page.data["next"], page.data["more"]) == (start + 5 + PULL_MAX_BATCHES, True)
    last = await sync.pull(jane, space, page.data["next"])
    assert steps(last, start) == [5 + PULL_MAX_BATCHES + 1]
    assert last.data["more"] is False


async def test_a_space_holds_thirty_members_listed_in_the_order_added(sync: Sync) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    members = [new_member() for _ in range(MAX_MEMBERS - 1)]
    for member in members:
        assert (await sync.add(owner, space, member)).status == 201
    full = await sync.add(owner, space, new_member())
    assert (full.status, full.error) == (409, "space_full")
    assert await sync.count(SyncMember, SyncMember.space_id == space) == MAX_MEMBERS
    # The owner first, then each as added, even when the clock has not moved between them.
    status = await sync.call(owner, "GET", f"/v1/spaces/{space}")
    assert status.data["members"] == [owner.key, *(member.key for member in members)]


async def test_making_a_space_needs_a_good_licence(make_sync: MakeSync) -> None:
    sync = await make_sync()
    owner = new_member()
    space = random_id()
    path = f"/v1/spaces/{space}"
    for body, status, error in (
        (b"not json", 400, "bad_request"),
        (b"[]", 400, "bad_request"),
        ({}, 402, "licence_malformed"),
        ({"licence": "dev"}, 402, "licence_malformed"),
        ({"licence": sync.licence(lasts_ms=-1)}, 402, "licence_expired"),
        ({"licence": sync.licence(features=("business",))}, 402, "licence_feature"),
    ):
        refused = await sync.call(owner, "POST", path, body=body)
        assert (refused.status, refused.error) == (status, error), body
    assert await sync.count(SyncSpace, SyncSpace.id == space) == 0

    assert (await sync.call(owner, "POST", path, body={"licence": sync.licence()})).status == 201
    exists = await sync.call(new_member(), "POST", path, body={"licence": sync.licence()})
    assert (exists.status, exists.error) == (409, "exists")

    # No licence key configured: every licence is refused.
    unset = await make_sync(licence_public_key=None)
    no_key = await unset.call(
        owner, "POST", f"/v1/spaces/{random_id()}", body={"licence": sync.licence()}
    )
    assert (no_key.status, no_key.error) == (402, "licence_no_key")


async def test_paths_that_are_not_routes_are_refused_in_the_same_shape(sync: Sync) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    for method, path in (
        ("GET", "/v1/spaces"),
        ("GET", "/v1/spaces/"),
        ("GET", "/v1/spaces/short"),
        ("GET", f"/v1/spaces/{random_id()}"),
        ("GET", f"/v1/spaces/{space}/"),
        ("GET", f"/v1/spaces/{space}/nothing"),
        ("PATCH", f"/v1/spaces/{space}"),
        ("POST", f"/v1/spaces/{space}/licence"),
        ("PUT", f"/v1/spaces/{space}/members/not-a-key"),
        ("DELETE", f"/v1/spaces/{space}/batches"),
    ):
        refused = await sync.call(owner, method, path)
        assert (refused.status, refused.data) == (404, {"error": "not_found"}), (method, path)


async def test_the_websocket_for_live_notices_is_not_served(sync: Sync) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    plain = await sync.call(owner, "GET", f"/v1/spaces/{space}/ws")
    assert (plain.status, plain.data) == (404, {"error": "ws_not_available"})


@pytest.mark.parametrize("can_deny", [True, False])
async def test_a_websocket_handshake_is_refused(tmp_path: Path, can_deny: bool) -> None:
    """A phone that tries to upgrade gets the same 404, or a plain refusal from a server
    that cannot answer a handshake with a response."""
    app = create_app(make_settings(tmp_path))
    path = f"/v1/spaces/{random_id()}/ws"
    scope = {
        "type": "websocket",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "scheme": "ws",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"key=k&t=1&n=n&sig=s",
        "root_path": "",
        "headers": [],
        "client": ("203.0.113.77", 51234),
        "server": ("test", 80),
        "subprotocols": [],
        "state": {},
        "extensions": {"websocket.http.response": {}} if can_deny else {},
    }
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "websocket.connect"}

    async def send(message: Any) -> None:
        sent.append(dict(message))

    await app(scope, receive, send)
    assert not any(message["type"] == "websocket.accept" for message in sent)
    if can_deny:
        start = next(m for m in sent if m["type"] == "websocket.http.response.start")
        assert start["status"] == 404
        body = b"".join(
            m.get("body", b"") for m in sent if m["type"] == "websocket.http.response.body"
        )
        assert json.loads(body) == {"error": "ws_not_available"}
    else:
        assert [m["type"] for m in sent] == ["websocket.close"]


# ---------------------------------------------------------------- privacy


def test_sync_tables_link_to_no_account() -> None:
    """These tables hold what the relay needs and nothing that names a person."""
    columns = {
        table.name: {column.name for column in table.columns}
        for table in Base.metadata.sorted_tables
        if table.name.startswith("sync_")
    }
    assert columns == {
        "sync_licences": {"digest", "spaces", "valid_until"},
        "sync_spaces": {
            "id",
            "owner_key",
            "valid_until",
            "first_cursor",
            "last_cursor",
            "licence",
            "stored_batches",
            "stored_bytes",
        },
        "sync_members": {"space_id", "key", "added_at", "acked", "pulled_on", "missed_upto"},
        "sync_batches": {
            "space_id",
            "cursor",
            "batch_id",
            "author",
            "recipient",
            "size",
            "hash",
            "at",
            "object_key",
        },
        "sync_nonces": {"digest", "expires_at"},
        "sync_pending_blobs": {"object_key", "created_at"},
    }
    for name in columns:
        for key in Base.metadata.tables[name].foreign_keys:
            assert key.column.table.name == "sync_spaces"
    for table in Base.metadata.sorted_tables:
        if not table.name.startswith("sync_"):
            assert not any(k.column.table.name.startswith("sync_") for k in table.foreign_keys)


async def test_sign_in_plays_no_part_and_of_the_licence_only_valid_until_and_a_digest_are_kept(
    sync: Sync,
) -> None:
    owner = new_member()
    space = random_id()
    account = "made-up-account-4f2a9c"
    now = sync.clock.ms
    token = licences.mint(sync.seed, expires_ms=now + 365 * DAY_MS, issued_ms=now, account=account)
    before = await _other_rows(sync)
    # An account's bearer token is neither needed nor looked at.
    made = await sync.call(
        owner,
        "POST",
        f"/v1/spaces/{space}",
        body={"licence": token},
        headers={"Authorization": "Bearer not-a-real-token"},
    )
    assert (made.status, made.data) == (
        201,
        {"space": space, "validUntil": sync.clock.ms + 365 * DAY_MS},
    )
    unsigned = await sync.client.get(
        f"/v1/spaces/{space}", headers={"Authorization": "Bearer not-a-real-token"}
    )
    assert unsigned.status_code == 401

    async with sync.maker() as session:
        row = (await session.execute(select(SyncSpace).where(SyncSpace.id == space))).scalar_one()
    assert (row.owner_key, row.valid_until, row.last_cursor) == (
        owner.key,
        sync.clock.ms + 365 * DAY_MS,
        row.first_cursor,
    )
    # The licence is kept as a digest keyed by the server: of the licence, not of the
    # account in it, which the server could match to its accounts.
    assert row.licence == _server_digest(sync, token)
    pepper = sync.app.state.settings.contact_pepper.get_secret_value().encode()
    of_account = hmac.new(pepper, b"sync-licence\x1f" + account.encode(), hashlib.sha256)
    payload, signature = token.split(".")[2:]
    stored = await _sync_values(sync)
    for kept in (token, payload, signature, account, of_account.digest()):
        assert not any(_holds(value, kept) for value in stored), kept
    # Nothing was written outside the sync tables.
    assert await _other_rows(sync) == before


def _server_digest(sync: Sync, token: str) -> bytes:
    """What this server keeps of ``token``: HMAC-SHA256 over its signed part, keyed with its
    contact pepper."""
    pepper = sync.app.state.settings.contact_pepper.get_secret_value().encode()
    signed = token.rsplit(".", 1)[0].encode()
    return hmac.new(pepper, b"sync-licence\x1f" + signed, hashlib.sha256).digest()


async def _sync_values(sync: Sync) -> list[Any]:
    """Every value in every row of the sync tables."""
    values: list[Any] = []
    async with sync.maker() as session:
        for table in Base.metadata.sorted_tables:
            if table.name.startswith("sync_"):
                for row in await session.execute(select(table)):
                    values += list(row)
    return values


def _holds(value: Any, kept: str | bytes) -> bool:
    if isinstance(kept, str) and isinstance(value, str):
        return kept in value
    if isinstance(kept, bytes) and isinstance(value, bytes):
        return kept in value
    return False


async def _other_rows(sync: Sync) -> dict[str, int]:
    counts: dict[str, int] = {}
    async with sync.maker() as session:
        for table in Base.metadata.sorted_tables:
            if not table.name.startswith("sync_"):
                counts[table.name] = (
                    await session.scalar(select(func.count()).select_from(table)) or 0
                )
    return counts


async def test_someone_who_may_not_do_a_thing_adds_no_rows(sync: Sync) -> None:
    owner, mallory = new_member(), new_member()
    space = await sync.new_space(owner)
    before = {table: await sync.count(table) for table in (SyncNonce, SyncSpace, SyncMember)}
    for refused in (
        await sync.pull(mallory, space),
        await sync.push(mallory, space, padded(1024)),
        await sync.pull(mallory, random_id()),
        await sync.call(mallory, "DELETE", f"/v1/spaces/{space}"),
        await sync.call(mallory, "POST", f"/v1/spaces/{random_id()}", body={"licence": "dev"}),
        await sync.push(owner, space, bytes(100)),
    ):
        assert refused.status in (400, 402, 403, 404), refused.data
    assert before == {
        table: await sync.count(table) for table in (SyncNonce, SyncSpace, SyncMember)
    }
    assert await sync.count(SyncPendingBlob) == 0


async def test_logs_carry_no_ids_keys_addresses_or_bodies(
    make_sync: MakeSync, capsys: pytest.CaptureFixture[str]
) -> None:
    sync = await make_sync()
    owner, jane = new_member(), new_member()
    capsys.readouterr()
    space = random_id()
    token = sync.licence()
    address = {"x-forwarded-for": "198.51.100.23"}
    await sync.call(owner, "POST", f"/v1/spaces/{space}", body={"licence": token}, headers=address)
    await sync.call(owner, "PUT", f"/v1/spaces/{space}/members/{jane.key}", headers=address)
    batch_id = random_id()
    batch = os.urandom(1024)
    pushed = await sync.push(owner, space, batch, batch_id, jane.key)
    pulled = await sync.pull(jane, space)
    await sync.pull(new_member(), space)
    await sync.call(owner, "DELETE", f"/v1/spaces/{space}", headers=address)

    logged = capsys.readouterr().out
    for line in ("sync.space_created", "sync.pushed", "sync.pulled", "sync.refused"):
        assert line in logged
    assert "/v1/spaces/{space}/batches" in logged  # the route's template, not its path
    for private in (
        space,
        owner.key,
        jane.key,
        batch_id,
        token,
        token.split(".")[2],
        b64url(batch),
        base64.b64encode(batch).decode(),
        pushed.signed["x-pc-nonce"],
        pulled.signed["x-pc-sig"],
        "198.51.100.23",
        "127.0.0.1",
    ):
        assert private not in logged


async def test_an_unexpected_error_is_answered_and_logged_without_details(
    make_sync: MakeSync, capsys: pytest.CaptureFixture[str]
) -> None:
    sync = await make_sync()
    owner = new_member()
    space = await sync.new_space(owner)

    class Broken(MemoryBlobStore):
        async def put(self, key: str, chunks: Any) -> None:
            raise OSError(f"could not write {key}")

    working = sync.app.state.blob_store
    sync.app.state.blob_store = Broken()
    capsys.readouterr()
    try:
        failed = await sync.push(owner, space, padded(1024))
    finally:
        sync.app.state.blob_store = working
    assert (failed.status, failed.data) == (500, {"error": "server_error"})
    logged = capsys.readouterr().out
    assert "sync.error" in logged
    assert "OSError" in logged
    assert "could not write" not in logged
    assert space not in logged
    # Nothing is left behind: no row, and no note of an object.
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 0
    assert await sync.count(SyncPendingBlob) == 0


# ---------------------------------------------------------------- retention


async def _purge(sync: Sync, *, days: int = 0) -> retention.PurgeResult:
    """Run the daily purge as ``ngome-purge`` does, ``days`` after the test's clock."""
    now = datetime.fromtimestamp(sync.clock.ms / 1000, UTC) + timedelta(days=days)
    settings: Settings = sync.app.state.settings
    async with sync.maker() as session:
        result = await retention.purge_expired(session, settings, now=now)
        await retention.sweep_all_deletions(session, sync.store)
    return result


async def test_the_purge_deletes_batches_everyone_has_pulled_once_they_are_old(
    sync: Sync,
) -> None:
    owner, jane, otieno = new_member(), new_member(), new_member()
    space = await sync.new_space(owner, lasts_ms=400 * DAY_MS)
    await sync.add(owner, space, jane)
    await sync.add(owner, space, otieno)
    for fill, to in ((1, None), (2, jane.key), (3, otieno.key)):
        assert (await sync.push(owner, space, padded(1024, fill), to=to)).status == 201
    keys = await sync.object_keys(space)
    assert len(keys) == 3

    # Jane has pulled everything. Otieno has only pulled past the first batch.
    start = await sync.first(space)
    seen = await sync.pull(jane, space)
    await sync.pull(jane, space, seen.data["next"])
    await sync.pull(otieno, space, start + 1)

    # Read, but not yet 90 days old: nothing goes.
    assert (await _purge(sync, days=89)).sync_batches == 0
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 3

    # 91 days on: the one for everyone and the one for Jane go; Otieno's waits for him.
    result = await _purge(sync, days=91)
    assert result.sync_batches == 2
    async with sync.maker() as session:
        left = list(
            await session.scalars(select(SyncBatch.cursor).where(SyncBatch.space_id == space))
        )
    assert left == [start + 3]
    # The objects went with their rows.
    async with sync.maker() as session:
        kept = await session.scalar(
            select(SyncBatch.object_key).where(
                SyncBatch.space_id == space, SyncBatch.cursor == start + 3
            )
        )
    assert kept is not None
    assert await sync.stored(kept) == padded(1024, 3)
    gone = [key for key in keys if key != kept]
    assert len(gone) == 2
    assert [await sync.stored(key) for key in gone] == [None, None]
    assert await sync.count(BlobDeletion, BlobDeletion.object_key.in_(gone)) == 0

    # Otieno still gets his batch, and cursors are never reused.
    assert steps(await sync.pull(otieno, space, start + 1), start) == [3]
    assert (await sync.push(owner, space, padded(1024))).data["cursor"] == start + 4
    # Once he is removed, nobody is left to read it.
    await sync.call(owner, "DELETE", f"/v1/spaces/{space}/members/{otieno.key}")
    assert (await _purge(sync, days=91)).sync_batches == 1


async def test_the_purge_clears_old_nonces_and_objects_left_by_dead_pushes(sync: Sync) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    await sync.pull(owner, space)
    assert await sync.count(SyncNonce) == 2

    # A push that died after writing its object: the note is there, the row is not.
    async def one_chunk() -> AsyncIterator[bytes]:
        yield padded(1024)

    dead = f"sync/{secrets.token_hex(16)}"
    await sync.store.put(dead, one_chunk())
    async with sync.maker() as session:
        session.add(SyncPendingBlob(object_key=dead, created_at=sync.clock.ms))
        await session.commit()

    # Too soon for either: the requests could still be replayed, the push could be running.
    early = await _purge(sync)
    assert (early.sync_nonces, early.sync_orphans) == (0, 0)
    assert await sync.stored(dead) is not None

    late = await _purge(sync, days=1)
    assert (late.sync_nonces, late.sync_orphans) == (2, 1)
    assert await sync.count(SyncNonce) == 0
    assert await sync.count(SyncPendingBlob) == 0
    assert await sync.stored(dead) is None


async def test_an_instance_sweeps_nonces_a_minute_after_they_run_out(sync: Sync) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    for _ in range(3):
        await sync.pull(owner, space)
    assert await sync.count(SyncNonce) == 4
    # Half a minute after those four ran out they are still kept: a copy of one of the
    # requests, opened in time, could still be on its way through.
    sync.clock.ms += CLOCK_WINDOW_MS + 30_000
    assert (await sync.pull(owner, space)).status == 200
    assert await sync.count(SyncNonce) == 5
    # Past the minute, the next sweep takes them. The two newer ones stay.
    sync.clock.ms += 61_000
    assert (await sync.pull(owner, space)).status == 200
    assert await sync.count(SyncNonce) == 2


async def test_the_purge_keeps_the_same_margin_for_nonces(sync: Sync) -> None:
    owner = new_member()
    await sync.new_space(owner)
    half_a_minute_past = sync.clock.ms + CLOCK_WINDOW_MS + 30_000
    async with sync.maker() as session:
        assert await service.purge_nonces(session, half_a_minute_past) == 0
        assert await service.purge_nonces(session, half_a_minute_past + 31_000) == 1


# ---------------------------------------------------------------- several instances


@postgres_only
async def test_concurrent_pushes_get_distinct_cursors(make_sync: MakeSync) -> None:
    """Two instances, two members, twenty pushes at once: every batch gets its own cursor,
    with none skipped."""
    one = await make_sync(**MANY_AT_ONCE)
    two = await make_sync(**MANY_AT_ONCE)
    owner, jane = new_member(), new_member()
    space = await one.new_space(owner)
    await one.add(owner, space, jane)

    pushes = [
        (one if n % 2 else two).push(owner if n % 4 < 2 else jane, space, padded(1024, n))
        for n in range(20)
    ]
    results = await asyncio.gather(*pushes)
    start = await one.first(space)
    assert [r.status for r in results] == [201] * 20, [r.data for r in results]
    assert sorted(r.data["cursor"] - start for r in results) == list(range(1, 21))

    status = await two.call(owner, "GET", f"/v1/spaces/{space}")
    assert status.data["cursor"] == start + 20
    # Each member gets the other's ten, in cursor order, with the bytes that were pushed.
    for member in (owner, jane):
        pulled = (await one.pull(member, space)).data
        cursors = [b["cursor"] for b in pulled["batches"]]
        assert len(cursors) == 10
        assert cursors == sorted(cursors)
        assert pulled["next"] == start + 20
        for batch in pulled["batches"]:
            assert len(set(from_b64url(batch["data"]))) == 1
    assert await one.count(SyncPendingBlob) == 0


@postgres_only
async def test_the_same_push_sent_to_two_instances_at_once_is_one_batch(
    make_sync: MakeSync,
) -> None:
    one = await make_sync()
    two = await make_sync()
    owner = new_member()
    space = await one.new_space(owner)
    start = await one.first(space)
    for attempt in range(5):
        batch_id = random_id()
        first, second = await asyncio.gather(
            one.push(owner, space, padded(2048, attempt), batch_id),
            two.push(owner, space, padded(2048, attempt), batch_id),
        )
        assert sorted([first.status, second.status]) == [200, 201]
        assert first.data["cursor"] == second.data["cursor"] == start + attempt + 1
        assert {first.data["duplicate"], second.data["duplicate"]} == {True, False}
    assert await one.count(SyncBatch, SyncBatch.space_id == space) == 5
    assert await one.count(SyncPendingBlob) == 0
    keys = await one.object_keys(space)
    assert [len(await one.stored(key) or b"") for key in keys] == [2048] * 5


@postgres_only
async def test_one_signed_request_sent_to_two_instances_at_once_is_accepted_once(
    make_sync: MakeSync,
) -> None:
    one = await make_sync()
    two = await make_sync()
    owner = new_member()
    space = await one.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    for attempt in range(5):
        batch = padded(1024, attempt)
        headers = {**sign(owner, "POST", path, batch, one.clock.ms), "x-pc-batch": random_id()}
        answers = await asyncio.gather(
            one.client.post(path, content=batch, headers=headers),
            two.client.post(path, content=batch, headers=headers),
        )
        assert sorted(a.status_code for a in answers) == [201, 401], [a.json() for a in answers]
        assert {"error": "replay"} in [a.json() for a in answers]

        signed = sign(owner, "GET", f"{path}?since=0", b"", one.clock.ms)
        pulls = await asyncio.gather(
            one.client.get(f"{path}?since=0", headers=signed),
            two.client.get(f"{path}?since=0", headers=signed),
        )
        assert sorted(p.status_code for p in pulls) == [200, 401]
    assert await one.count(SyncBatch, SyncBatch.space_id == space) == 5
    assert await one.count(SyncPendingBlob) == 0


@postgres_only
async def test_two_owners_making_the_same_space_at_once_make_it_once(make_sync: MakeSync) -> None:
    one = await make_sync()
    two = await make_sync()
    space = random_id()
    first, second = new_member(), new_member()
    made = await asyncio.gather(
        one.call(first, "POST", f"/v1/spaces/{space}", body={"licence": one.licence()}),
        two.call(second, "POST", f"/v1/spaces/{space}", body={"licence": one.licence()}),
    )
    assert sorted(m.status for m in made) == [201, 409]
    assert await one.count(SyncSpace, SyncSpace.id == space) == 1
    assert await one.count(SyncMember, SyncMember.space_id == space) == 1


@postgres_only
async def test_one_delete_sent_to_two_instances_at_once_deletes_once(make_sync: MakeSync) -> None:
    one = await make_sync()
    two = await make_sync()
    owner = new_member()
    space = await one.new_space(owner)
    await one.push(owner, space, padded(1024))
    path = f"/v1/spaces/{space}"
    signed = sign(owner, "DELETE", path, b"", one.clock.ms)
    answers = await asyncio.gather(
        one.client.delete(path, headers=signed), two.client.delete(path, headers=signed)
    )
    assert sorted(a.status_code for a in answers) == [200, 404]
    assert await one.rows(space) == {"spaces": 0, "members": 0, "batches": 0}
    # The owner makes the space again: the copy of the delete does not take it away.
    assert (await one.call(owner, "POST", path, body={"licence": one.licence()})).status == 201
    copy = await two.client.delete(path, headers=signed)
    assert (copy.status_code, copy.json()) == (401, {"error": "replay"})


@postgres_only
async def test_a_member_following_next_misses_nothing_while_others_push(
    make_sync: MakeSync,
) -> None:
    limits = {
        "group_sync_key_pushes_per_minute": 10_000,
        "group_sync_key_requests_per_minute": 10_000,
        "group_sync_address_requests_per_minute": 100_000,
        **MANY_AT_ONCE,
    }
    one = await make_sync(**limits)
    two = await make_sync(**limits)
    owner, jane, otieno = new_member(), new_member(), new_member()
    space = await one.new_space(owner)
    await one.add(owner, space, jane)
    await one.add(owner, space, otieno)
    total = 96
    done = asyncio.Event()

    async def push_all() -> list[int]:
        async def one_push(n: int) -> int:
            sender = owner if n % 3 else otieno
            pushed = await (one if n % 2 else two).push(
                sender, space, padded(1024, n % 250), to=jane.key if n % 2 else None
            )
            assert pushed.status == 201, pushed.data
            cursor: int = pushed.data["cursor"]
            return cursor

        cursors: list[int] = []
        for start in range(0, total, 12):
            cursors += await asyncio.gather(*(one_push(n) for n in range(start, start + 12)))
        done.set()
        return cursors

    async def pull_all() -> list[int]:
        got: list[int] = []
        cursor = 0
        while True:
            finished = done.is_set()
            pulled = await two.pull(jane, space, cursor)
            assert pulled.status == 200, pulled.data
            got += [b["cursor"] for b in pulled.data["batches"]]
            assert pulled.data["next"] >= cursor
            cursor = pulled.data["next"]
            if finished and not pulled.data["more"]:
                return got

    cursors, got = await asyncio.gather(push_all(), pull_all())
    start = await one.first(space)
    assert sorted(c - start for c in cursors) == list(range(1, total + 1))
    assert [c - start for c in got] == list(range(1, total + 1))  # Jane reads every batch


# ---------------------------------------------------------------- object storage


@pytest.mark.object_storage
@needs_s3
async def test_batches_go_to_object_storage_and_leave_it_with_the_space(tmp_path: Path) -> None:
    seed = new_licence_seed()
    settings = make_settings(
        tmp_path, licence_public_key=licences.public_key_of(seed), **S3_SETTINGS
    )
    app = create_app(settings)
    await _ensure_bucket(app.state.blob_store)
    async with app.state.engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    clock = Clock()
    app.state.group_sync.clock = clock
    transport = httpx.ASGITransport(app=app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            sync = Sync(app=app, client=client, clock=clock, seed=seed)
            owner, jane = new_member(), new_member()
            space = await sync.new_space(owner)
            await sync.add(owner, space, jane)
            batch = os.urandom(MAX_BATCH_BYTES)
            assert (await sync.push(owner, space, batch, to=jane.key)).status == 201
            assert (await sync.push(owner, space, padded(1024))).status == 201
            keys = await sync.object_keys(space)
            assert all(key.startswith("sync/") and space not in key for key in keys)
            assert await sync.stored(keys[0]) == batch
            pulled = await sync.pull(jane, space)
            assert from_b64url(pulled.data["batches"][0]["data"]) == batch
            assert (await sync.call(owner, "DELETE", f"/v1/spaces/{space}")).status == 200
            assert [await sync.stored(key) for key in keys] == [None, None]
            s3 = await app.state.blob_store._s3()
            listed = await s3.list_objects_v2(
                Bucket=str(S3_SETTINGS["vault_s3_bucket"]), Prefix="sync/"
            )
            assert not {item["Key"] for item in listed.get("Contents", [])} & set(keys)
    finally:
        await app.state.blob_store.aclose()
        await app.state.engine.dispose()


# ---------------------------------------------------------------- settings and the command


def test_the_licence_public_key_setting_is_checked(tmp_path: Path) -> None:
    public = licences.public_key_of(new_licence_seed())
    assert make_settings(tmp_path, licence_public_key=public).licence_public_key == public
    # Standard base64, as the app status key is written, is taken too.
    standard = base64.b64encode(from_b64url(public)).decode()
    assert make_settings(tmp_path, licence_public_key=standard).licence_public_key == public
    for unset in (None, "", "  "):
        assert make_settings(tmp_path, licence_public_key=unset).licence_public_key is None
    for bad in ("not a key", public[:-2], b64url(os.urandom(31)), b64url(os.urandom(33))):
        with pytest.raises(ValidationError, match="licence_public_key"):
            make_settings(tmp_path, licence_public_key=bad)


def test_the_licence_command_makes_a_pair_and_mints_without_showing_the_private_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    key_file = tmp_path / "licence.key"
    licences.main(["new", str(key_file)])
    made = capsys.readouterr()
    private = key_file.read_text().strip()
    assert len(base64.b64decode(private)) == 32
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    public = next(
        line.removeprefix("NGOME_LICENCE_PUBLIC_KEY=")
        for line in made.out.splitlines()
        if line.startswith("NGOME_LICENCE_PUBLIC_KEY=")
    )
    assert private not in made.out + made.err
    assert make_settings(tmp_path, licence_public_key=public).licence_public_key == public

    # It never writes over a key that is there.
    with pytest.raises(SystemExit, match="already exists"):
        licences.main(["new", str(key_file)])
    assert key_file.read_text().strip() == private

    licences.main(["public", "--key-file", str(key_file)])
    assert capsys.readouterr().out.strip() == public

    now = service.wall_clock_ms()
    verifier = _verifier(public)
    licences.main(["mint", "--key-file", str(key_file), "--days", "30"])
    minted = capsys.readouterr()
    assert private not in minted.out + minted.err
    result = verifier.verify(minted.out.strip(), now)
    assert result.valid_until is not None
    assert abs(result.valid_until - (now + 30 * DAY_MS)) < 60_000

    licences.main(["mint", "--key-file", str(key_file), "--minutes", "10"])
    short = verifier.verify(capsys.readouterr().out.strip(), now)
    assert short.valid_until is not None
    assert abs(short.valid_until - (now + 600_000)) < 60_000

    # The private key can come from the environment instead of a file.
    monkeypatch.setenv(licences.SEED_ENV, private)
    licences.main(["mint", "--feature", "business"])
    other = capsys.readouterr().out.strip()
    assert verifier.verify(other, now) == LicenceResult(why="feature")

    # A key it cannot use is refused without being shown.
    monkeypatch.setenv(licences.SEED_ENV, "bm90IGEga2V5IGF0IGFsbA==")
    with pytest.raises(SystemExit) as refused:
        licences.main(["mint"])
    assert "bm90IGEga2V5" not in str(refused.value)
    monkeypatch.delenv(licences.SEED_ENV)
    with pytest.raises(SystemExit, match="--key-file"):
        licences.main(["mint"])


# ---------------------------------------------------------------- replays, timing and care
# From the review of the pull request: each of these failed before its fix.


async def _raw_http(
    app: FastAPI,
    method: str,
    path: str,
    headers: dict[str, str],
    messages: list[dict[str, Any]],
) -> tuple[int | None, bytes]:
    """Drive the app as an HTTP server would, with full say over headers and body events."""
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()],
        "client": ("203.0.113.9", 1),
        "server": ("test", 80),
        "state": {},
    }
    waiting = list(messages)
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return waiting.pop(0) if waiting else {"type": "http.disconnect"}

    async def send(message: Any) -> None:
        sent.append(dict(message))

    await app(scope, receive, send)
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, body


async def test_a_request_is_timed_when_its_body_has_arrived_not_when_it_starts(
    sync: Sync,
) -> None:
    """A copy of a request, opened inside the clock window with its body held back until
    the nonce has been swept, must not get in."""
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    batch = padded(1024, 9)
    start = sync.clock.ms
    captured = sign(owner, "POST", path, batch, start)

    async def send(body: Any) -> httpx.Response:
        headers = {**captured, "x-pc-batch": random_id()}
        return await sync.client.post(path, content=body, headers=headers)

    assert (await send(batch)).status_code == 201
    assert (await send(batch)).json() == {"error": "replay"}

    release = asyncio.Event()

    async def held_body() -> AsyncIterator[bytes]:
        await release.wait()
        yield batch

    # Opened a second before the window closes.
    sync.clock.ms = start + CLOCK_WINDOW_MS - 1000
    held = asyncio.create_task(send(held_body()))
    await asyncio.sleep(0.3)
    assert not held.done()
    # Two minutes on. Any signed request makes the instance sweep old nonces.
    sync.clock.ms = start + CLOCK_WINDOW_MS + 121_000
    assert (await sync.pull(new_member(), random_id())).status == 404
    release.set()
    answer = await held
    assert (answer.status_code, answer.json()) == (401, {"error": "clock"})
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 1


async def test_a_request_without_a_body_held_open_is_timed_when_it_ends(sync: Sync) -> None:
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    assert (await sync.add(owner, space, jane)).status == 201
    start = sync.clock.ms
    removed = await sync.call(owner, "DELETE", f"/v1/spaces/{space}/members/{jane.key}")
    assert removed.status == 200
    # The owner changes their mind and adds Jane back.
    assert (await sync.add(owner, space, jane)).status == 201

    release = asyncio.Event()

    async def empty_but_late() -> AsyncIterator[bytes]:
        await release.wait()
        return
        yield b""  # pragma: no cover

    sync.clock.ms = start + CLOCK_WINDOW_MS - 1000
    held = asyncio.create_task(
        sync.client.request(
            "DELETE",
            f"/v1/spaces/{space}/members/{jane.key}",
            content=empty_but_late(),
            headers=removed.signed,
        )
    )
    await asyncio.sleep(0.3)
    sync.clock.ms = start + CLOCK_WINDOW_MS + 121_000
    assert (await sync.pull(new_member(), random_id())).status == 404
    release.set()
    answer = await held
    assert (answer.status_code, answer.json()) == (401, {"error": "clock"})
    assert (await sync.pull(jane, space)).status == 200


def _stalling(first: bytes, stall: asyncio.Event) -> AsyncIterator[bytes]:
    async def body() -> AsyncIterator[bytes]:
        if first:
            yield first
        await stall.wait()
        yield b""

    return body()


async def test_a_body_that_stalls_is_cut_off_whatever_length_it_declared(sync: Sync) -> None:
    """The time a body gets is earned by the bytes that arrive, not by the length it
    promises: declaring the largest body and sending nothing holds nothing open."""
    state = sync.app.state.group_sync
    state.body_idle_seconds = 0.2
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    never = asyncio.Event()
    signed = sign(owner, "POST", path, padded(1024), sync.clock.ms)
    for declared, sent in (
        (str(MAX_BATCH_BYTES + 1024), b""),  # the most a body may be, and none of it sent
        (str(MAX_BATCH_BYTES), padded(512)),  # a little, then nothing
        (None, padded(512)),  # in chunks, with no length declared
    ):
        headers = {**signed, "x-pc-batch": random_id()}
        if declared is not None:
            headers["content-length"] = declared
        began = time.monotonic()
        answer = await asyncio.wait_for(
            sync.client.post(path, content=_stalling(sent, never), headers=headers), timeout=10
        )
        assert (answer.status_code, answer.json()) == (408, {"error": "too_slow"}), declared
        assert time.monotonic() - began < 4, declared  # not the minutes its length would earn
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 0
    assert len(state.bodies) == 0
    never.set()


async def test_a_slow_but_steady_body_is_accepted(sync: Sync) -> None:
    """A phone on a slow uplink: bytes keep coming, above the slowest rate allowed, for
    longer than the idle limit and longer than a body may take without holding a place.
    Each byte that arrives earns the body more time."""
    state = sync.app.state.group_sync
    state.body_idle_seconds = 1.0
    state.body_free_seconds = 0.5
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    batch = padded(16 * 1024, 4)
    places: list[int] = []

    async def steady() -> AsyncIterator[bytes]:
        for start in range(0, len(batch), 1024):  # 1 KiB every 100 ms: 10 KiB a second
            await asyncio.sleep(0.1)
            places.append(len(state.bodies))
            yield batch[start : start + 1024]

    signed = sign(owner, "POST", path, batch, sync.clock.ms)
    began = time.monotonic()
    answer = await sync.client.post(
        path,
        content=steady(),
        headers={**signed, "x-pc-batch": random_id(), "content-length": str(len(batch))},
    )
    assert answer.status_code == 201, answer.json()
    assert time.monotonic() - began > 1.5 * state.body_idle_seconds
    # Once it had been arriving for a while it held a place, and it gave the place back.
    assert (places[-1], len(state.bodies)) == (1, 0)


async def test_a_body_that_trickles_below_the_slowest_rate_is_cut_off(sync: Sync) -> None:
    """Never idle, but so slow it would hold the connection for an hour."""
    state = sync.app.state.group_sync
    state.body_idle_seconds = 0.3
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    sent = 0

    async def trickle() -> AsyncIterator[bytes]:
        nonlocal sent
        while True:  # 32 bytes every 50 ms: 640 bytes a second, against 4 KiB a second
            await asyncio.sleep(0.05)
            sent += 32
            yield bytes(32)

    signed = sign(owner, "POST", path, padded(1024), sync.clock.ms)
    began = time.monotonic()
    answer = await asyncio.wait_for(
        sync.client.post(
            path,
            content=trickle(),
            headers={**signed, "x-pc-batch": random_id(), "content-length": "1024"},
        ),
        timeout=10,
    )
    assert (answer.status_code, answer.json()) == (408, {"error": "too_slow"})
    assert time.monotonic() - began < 4
    assert sent < 1024


async def test_only_so_many_bodies_are_received_at_once(make_sync: MakeSync) -> None:
    """A body that is slow to arrive takes one of a few places, per address and on the
    instance. With none left it is refused, so held or slow uploads cannot use up what
    sign-in and the vault need."""
    sync = await make_sync(group_sync_bodies_per_address=2, group_sync_bodies_per_instance=3)
    state = sync.app.state.group_sync
    state.body_free_seconds = 0.05  # how long a body may take before it needs a place
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    release = asyncio.Event()

    def upload(address: str, *, signed: bool = True) -> Any:
        """A push from ``address`` whose body stalls. Unsigned ones have headers of the
        right shape and a signature that is not one."""
        headers = sign(owner if signed else new_member(), "POST", path, b"", sync.clock.ms)
        if not signed:
            headers["x-pc-sig"] = "AAAA"
        headers.update({"x-pc-batch": random_id(), "x-forwarded-for": address})
        headers["content-length"] = str(MAX_BATCH_BYTES)
        return sync.client.post(path, content=_stalling(b"", release), headers=headers)

    async def places(count: int) -> None:
        """Wait until ``count`` slow bodies hold a place."""
        for _ in range(200):
            if len(state.bodies) == count:
                return
            await asyncio.sleep(0.05)
        raise AssertionError(f"{len(state.bodies)} places taken, not {count}")

    held = [asyncio.create_task(upload("203.0.113.5", signed=bool(n))) for n in range(2)]
    await places(2)
    assert not any(task.done() for task in held)

    # A third slow body from that address is refused as soon as it would need a place.
    over = await asyncio.wait_for(upload("203.0.113.5"), timeout=10)
    assert (over.status_code, over.json()) == (429, {"error": "rate_limited"})
    # Requests without a body are not held up by it, from the same address either.
    elsewhere = {"x-forwarded-for": "203.0.113.5"}
    assert (await sync.call(owner, "GET", f"/v1/spaces/{space}", headers=elsewhere)).status == 200

    # Another address has places of its own, until the instance has none left.
    held.append(asyncio.create_task(upload("198.51.100.7")))
    await places(3)
    full = await asyncio.wait_for(upload("192.0.2.44"), timeout=10)
    assert (full.status_code, full.json()) == (429, {"error": "rate_limited"})
    # The rest of the server is not touched by any of this.
    assert (await sync.client.get("/health")).status_code == 200

    release.set()
    answers = await asyncio.gather(*held)
    assert sorted(a.status_code for a in answers) == [400, 400, 401]  # not padded; no signature
    assert len(state.bodies) == 0
    assert (await sync.push(owner, space, padded(1024))).status == 201


async def test_bodies_that_arrive_at_once_take_no_place(make_sync: MakeSync) -> None:
    """Many phones behind one address pushing at the same moment are not held to the few
    places for slow bodies: a body that is all there within the free time is never counted."""
    sync = await make_sync(group_sync_bodies_per_address=1, group_sync_bodies_per_instance=1)
    sync.app.state.group_sync.body_free_seconds = 60  # so a busy machine cannot blur this
    path = f"/v1/spaces/{random_id()}/batches"

    def upload() -> Any:
        stranger = new_member()  # refused once the body is read: no such space
        headers = sign(stranger, "POST", path, padded(4096), sync.clock.ms)
        return sync.client.post(path, content=padded(4096), headers=headers)

    answers = await asyncio.gather(*(upload() for _ in range(12)))
    assert [a.status_code for a in answers] == [404] * 12
    assert len(sync.app.state.group_sync.bodies) == 0


async def test_a_body_left_unfinished_gives_its_place_back(sync: Sync) -> None:
    state = sync.app.state.group_sync
    state.body_idle_seconds = 0.2
    state.body_free_seconds = 0.05  # so each of these holds a place before it is cut off
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    never = asyncio.Event()
    signed = sign(owner, "POST", path, padded(1024), sync.clock.ms)
    for _ in range(6):  # more than an address may have in flight at once
        answer = await sync.client.post(
            path,
            content=_stalling(padded(100), never),
            headers={**signed, "content-length": "1024"},
        )
        assert answer.status_code == 408
    status, _ = await _raw_http(
        sync.app,
        "POST",
        path,
        {**sign(owner, "POST", path, padded(1024), sync.clock.ms), "content-length": "1024"},
        [{"type": "http.request", "body": padded(512), "more_body": True}],  # then gone
    )
    assert status != 500
    assert len(state.bodies) == 0
    never.set()


async def test_a_request_that_cannot_pass_is_refused_without_waiting_for_its_body(
    sync: Sync,
) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    never = asyncio.Event()

    async def held() -> AsyncIterator[bytes]:
        yield padded(512)
        await never.wait()
        yield padded(512)

    # No signature at all, and one made ten minutes ago: neither needs the body to refuse.
    stale = sign(owner, "POST", path, padded(1024), sync.clock.ms - 600_000)
    for headers, error in (({}, "unauthorized"), (stale, "clock")):
        answer = await asyncio.wait_for(
            sync.client.post(path, content=held(), headers=headers), timeout=5
        )
        assert (answer.status_code, answer.json()) == (401, {"error": error})
    never.set()


async def test_a_push_that_leaves_its_window_while_it_is_stored_is_refused(sync: Sync) -> None:
    """The window is looked at again when the nonce is written, however long the work took."""
    owner = new_member()
    space = await sync.new_space(owner)
    working = sync.app.state.blob_store
    clock = sync.clock
    stored: list[str] = []

    class Slow:
        async def put(self, key: str, chunks: Any) -> None:
            await working.put(key, chunks)
            stored.append(key)
            clock.ms += CLOCK_WINDOW_MS + 1000  # six minutes go by while the object is written

        def __getattr__(self, name: str) -> Any:
            return getattr(working, name)

    sync.app.state.blob_store = Slow()
    try:
        late = await sync.push(owner, space, padded(1024))
    finally:
        sync.app.state.blob_store = working
    assert (late.status, late.error) == (401, "clock")
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 0
    assert await sync.count(SyncPendingBlob) == 0
    assert [await sync.stored(key) for key in stored] == [None]


async def test_a_captured_request_stays_refused_after_the_space_is_deleted_and_made_again(
    sync: Sync,
) -> None:
    owner, jane, mallory = new_member(), new_member(), new_member()
    space = random_id()
    path = f"/v1/spaces/{space}"
    licence_body = {"licence": sync.licence()}
    made = await sync.call(owner, "POST", path, body=licence_body)
    assert made.status == 201
    add_mallory = await sync.add(owner, space, mallory)
    assert add_mallory.status == 201
    kicked = await sync.call(owner, "DELETE", f"{path}/members/{mallory.key}")
    assert kicked.status == 200
    deleted = await sync.call(owner, "DELETE", path)
    assert deleted.status == 200

    # A copy of the owner's own create would make the deleted space again.
    remade = await sync.call(owner, "POST", path, body=licence_body, reuse=made.signed)
    assert (remade.status, remade.error) == (401, "replay")
    assert await sync.count(SyncSpace, SyncSpace.id == space) == 0

    # The owner turns sync on again a minute later; the app uses the same space id.
    sync.clock.ms += 60_000
    assert (await sync.call(owner, "POST", path, body=licence_body)).status == 201
    assert (await sync.add(owner, space, jane)).status == 201
    assert (await sync.push(owner, space, padded(1024), to=jane.key)).status == 201

    # Copies of requests from before the delete, all still inside their five minutes.
    back = await sync.call(owner, "PUT", f"{path}/members/{mallory.key}", reuse=add_mallory.signed)
    assert (back.status, back.error) == (401, "replay")
    assert (await sync.pull(mallory, space)).error == "not_member"
    again = await sync.call(owner, "DELETE", path, reuse=deleted.signed)
    assert (again.status, again.error) == (401, "replay")
    assert await sync.count(SyncSpace, SyncSpace.id == space) == 1
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 1


async def test_a_replay_does_not_spend_the_members_allowance(make_sync: MakeSync) -> None:
    sync = await make_sync(group_sync_key_requests_per_minute=5, group_sync_key_pushes_per_minute=3)
    owner = new_member()
    space = await sync.new_space(owner)  # the owner's first request
    once = await sync.pull(owner, space)  # the second
    assert once.status == 200
    elsewhere = {"x-forwarded-for": "198.51.100.23"}  # whoever copied it, from their address
    pull_path = f"/v1/spaces/{space}/batches?since=0"
    replies = [
        (await sync.call(owner, "GET", pull_path, reuse=once.signed, headers=elsewhere)).error
        for _ in range(6)
    ]
    assert replies == ["replay"] * 6
    # The member is not held back by them.
    assert (await sync.pull(owner, space)).status == 200

    path = f"/v1/spaces/{space}/batches"
    batch = padded(1024)
    captured = sign(owner, "POST", path, batch, sync.clock.ms)
    for expected in (201, 401, 401, 401, 401):
        headers = {**captured, "x-pc-batch": random_id()}
        copy = await sync.client.post(path, content=batch, headers=headers)
        assert copy.status_code == expected
    # One push of three is used; the copies took none.
    assert (await sync.push(owner, space, padded(1024))).status == 201


async def test_a_replay_learns_nothing_from_the_headers_that_are_not_signed(sync: Sync) -> None:
    owner, jane, stranger = new_member(), new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    janes_batch = random_id()
    assert (await sync.push(jane, space, padded(1024, 3), batch_id=janes_batch)).status == 201

    path = f"/v1/spaces/{space}/batches"
    batch = padded(1024, 1)
    captured = sign(owner, "POST", path, batch, sync.clock.ms)
    first = await sync.client.post(
        path, content=batch, headers={**captured, "x-pc-batch": random_id()}
    )
    assert first.status_code == 201

    # X-PC-To and X-PC-Batch are outside the signature. A copy of the push must get the same
    # answer whatever they say: not who is a member, nor which batch ids are taken.
    for extra in (
        {"x-pc-batch": random_id(), "x-pc-to": jane.key},
        {"x-pc-batch": random_id(), "x-pc-to": stranger.key},
        {"x-pc-batch": janes_batch},
        {"x-pc-batch": "short"},
        {"x-pc-batch": random_id()},
    ):
        copy = await sync.client.post(path, content=batch, headers={**captured, **extra})
        assert (copy.status_code, copy.json()) == (401, {"error": "replay"}), extra


async def _made(sync: Sync, owner: Member, jane: Member, space: str, batches: int) -> int:
    """Make the space, add Jane and push ``batches`` to her. Returns its first cursor."""
    made = await sync.call(owner, "POST", f"/v1/spaces/{space}", body={"licence": sync.licence()})
    assert made.status == 201
    assert (await sync.add(owner, space, jane)).status == 201
    start = await sync.first(space)
    for n in range(batches):
        pushed = await sync.push(owner, space, padded(1024, n % 200), to=jane.key)
        assert pushed.data["cursor"] == start + n + 1
    return start


async def _phone(
    sync: Sync, member: Member, space: str, cursor: int, *, lose_first: bool = False
) -> tuple[int, list[int]]:
    """The pull loop of the app's ``GroupSync.syncOnce``: take ``next`` as the cursor and
    stop when ``more`` is false. With ``lose_first`` the first answer never reaches the
    phone (the connection dropped, or the app was killed before it kept the cursor), so it
    asks again from where it was. Returns the cursor it keeps and the cursors it got."""
    got: list[int] = []
    for _ in range(50):
        pulled = await sync.pull(member, space, cursor)
        assert pulled.status == 200, pulled.data
        if lose_first:
            lose_first = False
            continue
        got += [batch["cursor"] for batch in pulled.data["batches"]]
        cursor = pulled.data["next"]
        if not pulled.data["more"]:
            return cursor, got
    raise AssertionError("the phone would loop")


async def _remade(sync: Sync, owner: Member, jane: Member, space: str, batches: int) -> int:
    """The owner turns sync off and on again: the space is deleted and made under the same
    id, and ``batches`` are pushed to Jane, whose phone did not sync in between."""
    assert (await sync.call(owner, "DELETE", f"/v1/spaces/{space}")).status == 200
    return await _made(sync, owner, jane, space, batches)


async def test_a_cursor_from_before_the_space_was_deleted_and_made_again_starts_over(
    sync: Sync,
) -> None:
    owner, jane = new_member(), new_member()
    space = random_id()
    old_start = await _made(sync, owner, jane, space, 3)
    kept, got = await _phone(sync, jane, space, 0)
    assert (kept, got) == (old_start + 3, [old_start + 1, old_start + 2, old_start + 3])

    # The new space's cursors start somewhere else, so the cursor her phone kept is not one
    # of its own: she gets everything, and the cursor her phone keeps next is the new one's.
    start = await _remade(sync, owner, jane, space, 2)
    assert not start <= kept <= start + 2
    pulled = await sync.pull(jane, space, since=kept)
    assert steps(pulled, start) == [1, 2]
    assert (pulled.data["next"], pulled.data["more"]) == (start + 2, False)
    assert (await sync.pull(jane, space, since=start + 2)).data["batches"] == []

    # A cursor from outside the space's range marks nothing as pulled, whether it is below
    # where the space starts or beyond what it has given out. Retention keeps her batches.
    for made_up in (1, start - 1, start + 3, kept, 2**53 - 1):
        again = await sync.pull(jane, space, since=made_up)
        assert steps(again, start) == [1, 2], made_up
    async with sync.maker() as session:
        acked = await session.scalar(
            select(SyncMember.acked).where(SyncMember.space_id == space, SyncMember.key == jane.key)
        )
    assert acked == start + 2  # only what she asked from with a cursor of this space


async def test_a_lost_answer_after_the_space_is_made_again_loses_nothing(sync: Sync) -> None:
    owner, jane = new_member(), new_member()
    space = random_id()
    await _made(sync, owner, jane, space, 3)
    kept, _ = await _phone(sync, jane, space, 0)
    start = await _remade(sync, owner, jane, space, 5)
    # Her phone asks with its old cursor; the answer is lost on the way; it asks again.
    kept, got = await _phone(sync, jane, space, kept, lose_first=True)
    assert [c - start for c in got] == [1, 2, 3, 4, 5]
    assert kept == start + 5


async def test_a_failed_pull_after_the_space_is_made_again_loses_nothing(sync: Sync) -> None:
    """The store fails once while the first pull reads objects. The phone gets a 500, which
    the app tries again by itself, and asks again with the old cursor."""
    owner, jane = new_member(), new_member()
    space = random_id()
    await _made(sync, owner, jane, space, 3)
    kept, _ = await _phone(sync, jane, space, 0)
    start = await _remade(sync, owner, jane, space, 5)

    working = sync.app.state.blob_store
    failed = False

    class Flaky:
        async def open(self, key: str) -> Any:
            nonlocal failed
            if not failed:
                failed = True
                raise OSError("the store hiccups")
            return await working.open(key)

        def __getattr__(self, name: str) -> Any:
            return getattr(working, name)

    sync.app.state.blob_store = Flaky()
    try:
        first = await sync.pull(jane, space, kept)
        assert (first.status, first.data) == (500, {"error": "server_error"})
        kept, got = await _phone(sync, jane, space, kept)
    finally:
        sync.app.state.blob_store = working
    assert [c - start for c in got] == [1, 2, 3, 4, 5]


async def test_a_second_phone_after_the_space_is_made_again_gets_everything_too(
    sync: Sync,
) -> None:
    owner, jane = new_member(), new_member()
    space = random_id()
    old_start = await _made(sync, owner, jane, space, 4)
    one_kept, _ = await _phone(sync, jane, space, 0)  # one of her phones is at the fourth
    other_kept = old_start + 2  # the other stopped at the second
    start = await _remade(sync, owner, jane, space, 5)
    for old in (one_kept, other_kept):
        kept, got = await _phone(sync, jane, space, old)
        assert [c - start for c in got] == [1, 2, 3, 4, 5]
        assert kept == start + 5


async def test_a_lost_first_page_after_the_space_is_made_again_loses_nothing(
    make_sync: MakeSync,
) -> None:
    sync = await make_sync(
        group_sync_key_pushes_per_minute=1000,
        group_sync_key_requests_per_minute=1000,
        group_sync_address_requests_per_minute=5000,
    )
    owner, jane = new_member(), new_member()
    space = random_id()
    await _made(sync, owner, jane, space, 7)
    kept, _ = await _phone(sync, jane, space, 0)
    start = await _remade(sync, owner, jane, space, 130)
    kept, got = await _phone(sync, jane, space, kept, lose_first=True)
    assert [c - start for c in got] == list(range(1, 131))
    assert kept == start + 130


async def test_ordinary_sequences_of_one_phone_are_untouched_by_the_cursor_rule(
    make_sync: MakeSync,
) -> None:
    sync = await make_sync(
        group_sync_key_pushes_per_minute=1000, group_sync_key_requests_per_minute=1000
    )
    owner, jane = new_member(), new_member()
    space = random_id()
    start = await _made(sync, owner, jane, space, 3)
    # A lost answer and a retry, in the same space.
    kept, got = await _phone(sync, jane, space, 0, lose_first=True)
    assert (kept - start, [c - start for c in got]) == (3, [1, 2, 3])
    # Nothing new, asked several times.
    for _ in range(3):
        assert await _phone(sync, jane, space, kept) == (start + 3, [])
    # Batches that are not for her move her cursor past them; so do her own.
    assert (await sync.push(jane, space, padded(1024))).status == 201
    assert (await sync.push(owner, space, padded(1024), to=owner.key)).status == 201
    kept, got = await _phone(sync, jane, space, kept)
    assert (kept - start, got) == (5, [])
    # A phone restored from a backup holds an older cursor: it gets those again, no more.
    restored, got = await _phone(sync, jane, space, start + 1)
    assert (restored - start, [c - start for c in got]) == (5, [2, 3])
    # The cursor a new member is told to start from is one of the space's own.
    assert (await _phone(sync, jane, space, start))[1] == [start + 1, start + 2, start + 3]
    # Removed and added again in the same space: she carries on from her cursor.
    removed = await sync.call(owner, "DELETE", f"/v1/spaces/{space}/members/{jane.key}")
    assert removed.status == 200
    assert (await sync.push(owner, space, padded(1024))).status == 201  # 6, while she is out
    assert (await sync.add(owner, space, jane)).status == 201
    assert (await sync.push(owner, space, padded(1024), to=jane.key)).status == 201  # 7
    kept, got = await _phone(sync, jane, space, kept)
    assert (kept - start, [c - start for c in got]) == (7, [6, 7])
    # Retention removes what she has pulled; her next syncs carry on.
    async with sync.maker() as session:
        await service.purge(session, now_ms=sync.clock.ms + 1, min_keep_ms=0)
    assert (await sync.push(owner, space, padded(1024), to=jane.key)).status == 201  # 8
    kept, got = await _phone(sync, jane, space, kept)
    assert (kept - start, [c - start for c in got]) == (8, [8])
    # A phone starting again after retention: nothing to fetch again, no loop, no error.
    assert (await _phone(sync, jane, space, 0))[0] == start + 8


class _Phones:
    """One shared space and one phone for each of four members, driven at random: what each
    phone keeps and has been given, and what its member is owed."""

    def __init__(self, sync: Sync, seed: int) -> None:
        self.sync = sync
        # Seeded, so a failing run can be run again as it was. Nothing here is a secret.
        self.rnd = random.Random(seed)  # noqa: S311
        self.owner = new_member()
        self.others = [new_member() for _ in range(3)]
        self.everyone = [self.owner, *self.others]
        self.space = random_id()
        self.path = f"/v1/spaces/{self.space}"
        self.on_server: set[str] = set()
        self.cursor = {m.key: 0 for m in self.everyone}  # the cursor each phone keeps
        # Batch ids sent to each member since they were last added, and those their phone has.
        self.owed: dict[str, list[str]] = {m.key: [] for m in self.everyone}
        self.got: dict[str, set[str]] = {m.key: set() for m in self.everyone}

    async def make(self) -> None:
        body = {"licence": self.sync.licence()}
        assert (await self.sync.call(self.owner, "POST", self.path, body=body)).status == 201
        self.on_server = {self.owner.key}
        self.owed = {key: [] for key in self.owed}
        self.cursor[self.owner.key] = 0  # the owner's phone clears its own on turning sync off

    async def phone(self, member: Member, *, lossy: bool = True) -> None:
        """One sync of ``member``'s phone, as the app does it. When ``lossy``, an answer now
        and then never arrives and the phone asks again from the cursor it kept."""
        for _ in range(60):
            pulled = await self.sync.pull(member, self.space, self.cursor[member.key])
            if pulled.status == 404:
                self.cursor[member.key] = 0  # the app clears the cursor on not_found
                return
            if pulled.status == 403:
                return  # waiting to be added; the cursor is kept
            assert pulled.status == 200, (pulled.status, pulled.data)
            if lossy and self.rnd.random() < 0.15:
                continue
            self.got[member.key].update(batch["id"] for batch in pulled.data["batches"])
            self.cursor[member.key] = pulled.data["next"]
            if not pulled.data["more"]:
                return
        raise AssertionError("the phone would loop")

    async def remake(self) -> None:
        assert (await self.sync.call(self.owner, "DELETE", self.path)).status == 200
        for member in self.others:  # some phones notice the space is gone, some do not
            if self.rnd.random() < 0.4:
                await self.phone(member)
        await self.make()

    async def add(self) -> None:
        member = self.rnd.choice(self.others)
        added = await self.sync.add(self.owner, self.space, member)
        assert added.status in (200, 201), added.data
        if added.status == 201:
            self.on_server.add(member.key)
            self.owed[member.key] = []

    async def remove(self) -> None:
        member = self.rnd.choice(self.others)
        path = f"{self.path}/members/{member.key}"
        assert (await self.sync.call(self.owner, "DELETE", path)).status == 200
        self.on_server.discard(member.key)
        self.owed[member.key] = []

    async def push(self) -> None:
        sender, to = self.rnd.sample(self.everyone, 2)
        if sender.key in self.on_server and to.key in self.on_server:
            batch_id = random_id()
            batch = padded(self.rnd.choice([1024, 2048, 4096]), self.rnd.randrange(250))
            pushed = await self.sync.push(sender, self.space, batch, batch_id=batch_id, to=to.key)
            assert pushed.status == 201, pushed.data
            self.owed[to.key].append(batch_id)

    async def sync_one(self) -> None:
        await self.phone(self.rnd.choice(self.everyone))

    async def purge(self) -> None:
        async with self.sync.maker() as session:
            await service.purge(session, now_ms=self.sync.clock.ms + 1, min_keep_ms=0)
        self.sync.clock.ms += 5

    def missing(self, member: Member) -> list[str]:
        if member.key not in self.on_server:
            return []
        return [batch for batch in self.owed[member.key] if batch not in self.got[member.key]]


@pytest.mark.parametrize("seed", [1, 2, 3])
async def test_random_sequences_lose_no_batch(make_sync: MakeSync, seed: int) -> None:
    """Pushes, syncs, members added and removed, the space deleted and made again, the
    purge, and answers that never arrive, in a random order. Each phone must end with every
    batch sent to its member since the member was last added."""
    sync = await make_sync(
        group_sync_key_pushes_per_minute=100_000,
        group_sync_key_requests_per_minute=100_000,
        group_sync_address_requests_per_minute=1_000_000,
    )
    phones = _Phones(sync, seed)
    await phones.make()
    steps_ = [phones.push, phones.sync_one, phones.add, phones.remove, phones.remake, phones.purge]
    for _ in range(200):
        await phones.rnd.choices(steps_, [45, 30, 10, 5, 4, 6])[0]()
    for member in phones.everyone:
        await phones.phone(member, lossy=False)
        missing = phones.missing(member)
        assert not missing, f"{len(missing)} batches never reached a phone"


async def test_a_batch_whose_object_is_missing_is_not_skipped(sync: Sync) -> None:
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    for n in range(3):
        assert (await sync.push(owner, space, padded(1024, n), to=jane.key)).status == 201
    keys = await sync.object_keys(space)
    start = await sync.first(space)
    lost = await sync.stored(keys[1])
    assert lost is not None
    await sync.store.delete(keys[1])  # the store lost it, or the server reads another store

    # What comes before the gap is delivered; the gap itself is an error, not a skip.
    pulled = await sync.pull(jane, space)
    assert steps(pulled, start) == [1]
    assert (pulled.data["next"], pulled.data["more"]) == (start + 1, True)
    stuck = await sync.pull(jane, space, since=start + 1)
    assert (stuck.status, stuck.data) == (500, {"error": "server_error"})
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 3

    async def one_chunk() -> AsyncIterator[bytes]:
        yield lost

    await sync.store.put(keys[1], one_chunk())  # the object is back
    rest = await sync.pull(jane, space, since=start + 1)
    assert steps(rest, start) == [2, 3]
    assert (rest.data["next"], rest.data["more"]) == (start + 3, False)


async def test_lost_batches_are_counted_and_dropped_only_when_asked(sync: Sync) -> None:
    """What ``ngome-purge lost-batches`` does: the way out when an object is truly gone."""
    owner, jane = new_member(), new_member()
    space = random_id()
    start = await _made(sync, owner, jane, space, 4)
    keys = await sync.object_keys(space)
    await sync.store.delete(keys[1])

    async with sync.maker() as session:
        found = await repair.lost_batches(session, sync.store)
    assert found == repair.LostBatches(checked=4, lost=1, dropped=0)
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 4
    # Her phone gets the first and is then stopped at the gap, each time it syncs.
    pulled = await sync.pull(jane, space)
    assert (steps(pulled, start), pulled.data["more"]) == ([1], True)
    assert (await sync.pull(jane, space, start + 1)).status == 500

    async with sync.maker() as session:
        dropped = await repair.lost_batches(session, sync.store, drop=True)
    assert dropped == repair.LostBatches(checked=4, lost=1, dropped=1)
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 3
    # With the row gone her phone carries on past it.
    kept, got = await _phone(sync, jane, space, start + 1)
    assert ([c - start for c in got], kept) == ([3, 4], start + 4)

    # Most objects missing is what the wrong blob store looks like: nothing is dropped.
    for key in (keys[0], keys[2]):
        await sync.store.delete(key)
    async with sync.maker() as session:
        with pytest.raises(repair.WrongStoreError):
            await repair.lost_batches(session, sync.store, drop=True)
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 3
    async with sync.maker() as session:
        forced = await repair.lost_batches(session, sync.store, drop=True, even_if_most=True)
    assert forced == repair.LostBatches(checked=3, lost=2, dropped=2)
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 1


def test_the_purge_command_counts_lost_batches_and_refuses_the_wrong_store(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    key = "k" * 43

    async def seed() -> None:
        engine = create_engine(settings.database_url)
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        async with create_sessionmaker(engine)() as session:
            space = random_id()
            session.add(
                SyncSpace(id=space, owner_key=key, valid_until=1, first_cursor=5, last_cursor=7)
            )
            await session.flush()
            for cursor in (6, 7):  # two batches whose objects were never stored
                session.add(
                    SyncBatch(
                        space_id=space,
                        cursor=cursor,
                        batch_id=random_id(),
                        author=key,
                        recipient=None,
                        size=1024,
                        hash="h" * 43,
                        at=1,
                        object_key=f"sync/{secrets.token_hex(16)}",
                    )
                )
            await session.commit()
        await engine.dispose()

    async def batches() -> int:
        engine = create_engine(settings.database_url)
        async with create_sessionmaker(engine)() as session:
            total = await session.scalar(select(func.count()).select_from(SyncBatch))
        await engine.dispose()
        return total or 0

    asyncio.run(seed())
    for name in ("database_url", "jwt_secret", "contact_pepper"):
        value = getattr(settings, name)
        raw = value.get_secret_value() if hasattr(value, "get_secret_value") else value
        monkeypatch.setenv(f"NGOME_{name.upper()}", raw)
    monkeypatch.setenv("NGOME_ENVIRONMENT", "test")
    monkeypatch.setenv("NGOME_LOG_JSON", "false")
    get_settings.cache_clear()
    try:
        retention.main(["lost-batches"])  # counts, deletes nothing
        assert asyncio.run(batches()) == 2
        logged = re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)  # without colours
        assert "sync.lost_batches" in logged
        assert "checked=2" in logged
        assert "lost=2" in logged
        with pytest.raises(SystemExit) as refused:
            retention.main(["lost-batches", "--drop"])  # every object missing: the wrong store
        assert refused.value.code == 2
        assert asyncio.run(batches()) == 2
        assert "NGOME_VAULT_BLOB_STORE" in capsys.readouterr().err
        retention.main(["lost-batches", "--drop", "--even-if-most"])
        assert asyncio.run(batches()) == 0
    finally:
        get_settings.cache_clear()


async def test_a_batch_deleted_while_a_pull_reads_it_is_passed_over(sync: Sync) -> None:
    """Retention can take a batch between a pull's query and its read: row and object."""
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    for n in range(3):
        assert (await sync.push(owner, space, padded(1024, n), to=jane.key)).status == 201
    keys = await sync.object_keys(space)
    working = sync.app.state.blob_store
    maker = sync.maker

    class Racing:
        async def open(self, key: str) -> Any:
            if key == keys[1]:
                async with maker() as session:
                    await session.execute(delete(SyncBatch).where(SyncBatch.object_key == key))
                    await session.commit()
                await working.delete(key)
            return await working.open(key)

        def __getattr__(self, name: str) -> Any:
            return getattr(working, name)

    sync.app.state.blob_store = Racing()
    try:
        pulled = await sync.pull(jane, space)
    finally:
        sync.app.state.blob_store = working
    start = await sync.first(space)
    assert pulled.status == 200
    assert steps(pulled, start) == [1, 3]
    assert (pulled.data["next"], pulled.data["more"]) == (start + 3, False)


def _downgrade(connection: Any, revision: str) -> None:
    config = Config(str(ALEMBIC_INI))
    config.attributes["configure_logger"] = False
    config.attributes["connection"] = connection
    command.downgrade(config, revision)


@pytest.mark.parametrize("backend", BACKENDS)
async def test_undoing_the_migration_queues_every_object_for_deletion(
    backend: str, tmp_path: Path
) -> None:
    url = POSTGRES_URL if backend == "postgres" else f"sqlite+aiosqlite:///{tmp_path / 'm.db'}"
    assert url is not None
    engine = create_engine(url)
    key = "k" * 43
    stored, noted, both = (f"sync/{secrets.token_hex(16)}" for _ in range(3))
    try:
        await upgrade_to_head(engine, ALEMBIC_INI)
        async with create_sessionmaker(engine)() as session:
            space = random_id()
            session.add(
                SyncSpace(id=space, owner_key=key, valid_until=1, first_cursor=0, last_cursor=1)
            )
            await session.flush()
            session.add(
                SyncBatch(
                    space_id=space,
                    cursor=1,
                    batch_id=random_id(),
                    author=key,
                    recipient=None,
                    size=1024,
                    hash="h" * 43,
                    at=1,
                    object_key=stored,
                )
            )
            session.add_all(SyncPendingBlob(object_key=k, created_at=1) for k in (noted, both))
            session.add(BlobDeletion(object_key=both))  # queued already: not queued twice
            await session.commit()

        async with engine.begin() as connection:
            await connection.run_sync(_downgrade, "0008")

        async with engine.connect() as connection:
            tables = await connection.run_sync(lambda c: inspect(c).get_table_names())
            queued = set(
                await connection.scalars(
                    select(BlobDeletion.object_key).where(
                        BlobDeletion.object_key.in_([stored, noted, both])
                    )
                )
            )
        assert not [name for name in tables if name.startswith("sync_")]
        assert queued == {stored, noted, both}
    finally:
        async with create_sessionmaker(engine)() as session:
            await session.execute(
                delete(BlobDeletion).where(BlobDeletion.object_key.in_([stored, noted, both]))
            )
            await session.commit()
        await upgrade_to_head(engine, ALEMBIC_INI)
        await engine.dispose()


# The eight points of small order on Ed25519, worked out from the curve rather than copied.
_P = 2**255 - 19
_D = (-121665 * pow(121666, -1, _P)) % _P


def _point(raw: bytes) -> tuple[int, int] | None:
    """Decode as a lenient verifier does: any y below 2^255, either sign."""
    y = (int.from_bytes(raw, "little") & ((1 << 255) - 1)) % _P
    u, v = (y * y - 1) % _P, (_D * y * y + 1) % _P
    x = (u * pow(v, 3, _P) * pow(u * pow(v, 7, _P), (_P - 5) // 8, _P)) % _P
    if (v * x * x - u) % _P != 0:
        if (v * x * x + u) % _P != 0:
            return None
        x = (x * pow(2, (_P - 1) // 4, _P)) % _P
    return (x if x % 2 == raw[31] >> 7 else (_P - x) % _P, y)


def _times_eight(point: tuple[int, int]) -> tuple[int, int]:
    x, y = point
    for _ in range(3):
        t = _D * x * x * y * y % _P
        x, y = (2 * x * y) * pow(1 + t, -1, _P) % _P, (y * y + x * x) * pow(1 - t, -1, _P) % _P
    return x, y


def _small_order_encodings() -> list[bytes]:
    order_eight = int.from_bytes(
        bytes.fromhex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"), "little"
    )
    encodings = []
    for y in (0, 1, _P - 1, order_eight, _P - order_eight):
        for spelt in (y, y + _P):  # the second is the same y, not reduced
            if spelt < 2**255:
                for sign_bit in (0, 1):
                    encodings.append((spelt | sign_bit << 255).to_bytes(32, "little"))
    return encodings


def test_keys_of_small_order_are_refused(tmp_path: Path) -> None:
    """Such a key "signs" anything: with the identity as the key, the identity and zero are
    a valid signature over every message."""
    encodings = _small_order_encodings()
    assert len(encodings) == 14
    for raw in encodings:
        point = _point(raw)
        assert point is not None
        assert _times_eight(point) == (0, 1)
        assert is_small_order(raw)
        assert not is_key(b64url(raw))
        with pytest.raises(ValidationError, match="licence_public_key"):
            make_settings(tmp_path, licence_public_key=b64url(raw))
        with pytest.raises(ValidationError, match="licence_public_key"):
            make_settings(tmp_path, licence_public_key=base64.b64encode(raw).decode())

    identity = bytes([1]) + bytes(31)
    forged = b64url(identity + bytes(32))
    assert not verify_ed25519(b64url(identity), b"anything at all", forged)
    now = service.wall_clock_ms()
    parts = SignedParts(key=b64url(identity), time=str(now), nonce=random_id(), sig=forged)
    assert check_signature(parts, "GET", "/v1/spaces/x", b"", now) == "malformed"
    licence_text = "pclic.1." + b64url(b'{"v":1,"exp":9999999999999,"features":["group-sync"]}')
    forged_licence = f"{licence_text}.{forged}"
    assert _verifier(b64url(identity)).verify(forged_licence, now) == LicenceResult(why="signature")

    # Real keys are untouched.
    member = new_member()
    assert is_key(member.key)
    assert not is_small_order(from_b64url(member.key))


async def test_a_key_of_small_order_cannot_sign_a_request_or_be_made_a_member(sync: Sync) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    identity = b64url(bytes([1]) + bytes(31))
    forged = {
        "x-pc-key": identity,
        "x-pc-time": str(sync.clock.ms),
        "x-pc-nonce": random_id(),
        "x-pc-sig": b64url(bytes([1]) + bytes(63)),
    }
    refused = await sync.client.post(
        f"/v1/spaces/{random_id()}", content=b'{"licence": "x"}', headers=forged
    )
    assert (refused.status_code, refused.json()) == (401, {"error": "unauthorized"})
    added = await sync.call(owner, "PUT", f"/v1/spaces/{space}/members/{identity}")
    assert (added.status, added.error) == (404, "not_found")
    to = await sync.push(owner, space, padded(1024), to=identity)
    assert (to.status, to.error) == (400, "bad_recipient")


def test_a_key_has_one_spelling() -> None:
    """Base64 leaves two bits spare in 43 characters, so four texts decode to one key. Only
    the one the app writes is a key here, so a member has one name."""
    member = new_member()
    raw = from_b64url(member.key)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(member.key[-1])
    spellings = [member.key[:-1] + alphabet[(last & ~3) | n] for n in range(4)]
    assert all(from_b64url(spelling) == raw for spelling in spellings)
    assert [spelling for spelling in spellings if is_key(spelling)] == [member.key]


async def test_a_content_length_that_is_not_plain_digits_is_not_a_server_error(
    sync: Sync,
) -> None:
    """An HTTP server would refuse such a header itself; the app must not fall over if one
    lets it through."""
    status, body = await _raw_http(
        sync.app,
        "GET",
        f"/v1/spaces/{random_id()}",
        {"content-length": "²"},
        [{"type": "http.request", "body": b"", "more_body": False}],
    )
    assert (status, json.loads(body)) == (401, {"error": "unauthorized"})


async def test_a_caller_who_goes_away_mid_body_is_not_logged_as_an_error(
    make_sync: MakeSync, capsys: pytest.CaptureFixture[str]
) -> None:
    sync = await make_sync()
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    signed = sign(owner, "POST", path, padded(1024), sync.clock.ms)
    capsys.readouterr()
    status, _ = await _raw_http(
        sync.app,
        "POST",
        path,
        {**signed, "x-pc-batch": random_id()},
        [{"type": "http.request", "body": padded(512), "more_body": True}],  # then gone
    )
    logged = capsys.readouterr().out
    assert status != 500
    assert "sync.error" not in logged
    assert "Traceback" not in logged
    assert await sync.count(SyncBatch, SyncBatch.space_id == space) == 0


async def test_the_size_cap_holds_for_a_body_sent_in_chunks(sync: Sync) -> None:
    owner = new_member()
    space = await sync.new_space(owner)
    path = f"/v1/spaces/{space}/batches"
    sent = 0

    async def endless() -> AsyncIterator[bytes]:
        nonlocal sent
        while True:  # no Content-Length, and no end
            sent += 64 * 1024
            yield bytes(64 * 1024)

    signed = sign(owner, "POST", path, b"", sync.clock.ms)
    refused = await asyncio.wait_for(
        sync.client.post(path, content=endless(), headers={**signed, "x-pc-batch": random_id()}),
        timeout=10,
    )
    assert (refused.status_code, refused.json()) == (413, {"error": "too_large"})
    assert sent <= MAX_BATCH_BYTES + 128 * 1024  # stopped reading just past the cap


# ---------------------------------------------------------------- quotas (decision 0038)


async def _licence_spaces(sync: Sync, token: str) -> int | None:
    """How many spaces the server counts on ``token``, or None when it keeps no row for it."""
    async with sync.maker() as session:
        return await session.scalar(
            select(SyncLicence.spaces).where(SyncLicence.digest == _server_digest(sync, token))
        )


async def _held_by(sync: Sync, token: str) -> int:
    """How many spaces hold ``token``, counted from the spaces themselves."""
    return await sync.count(SyncSpace, SyncSpace.licence == _server_digest(sync, token))


async def _stored(sync: Sync, space: str) -> tuple[int, int]:
    """What the space's row says it stores: batches and bytes."""
    async with sync.maker() as session:
        row = (
            await session.execute(
                select(SyncSpace.stored_batches, SyncSpace.stored_bytes).where(
                    SyncSpace.id == space
                )
            )
        ).one()
    return row.stored_batches, row.stored_bytes


async def _counted(sync: Sync, space: str) -> tuple[int, int]:
    """What the space stores, counted from its batches."""
    async with sync.maker() as session:
        row = (
            await session.execute(
                select(func.count(), func.coalesce(func.sum(SyncBatch.size), 0)).where(
                    SyncBatch.space_id == space
                )
            )
        ).one()
    return row[0], row[1]


async def _make(sync: Sync, token: str, owner: Member | None = None) -> tuple[Result, str]:
    space = random_id()
    made = await sync.call(
        owner or new_member(), "POST", f"/v1/spaces/{space}", body={"licence": token}
    )
    return made, space


def test_a_licence_has_one_digest_keyed_by_the_server() -> None:
    seed = new_licence_seed()
    public = licences.public_key_of(seed)
    verifier = _verifier(public)
    now = service.wall_clock_ms()
    one = licence(seed, now_ms=now, expires_ms=now + DAY_MS)
    digest = verifier.verify(one, now).digest
    assert digest is not None
    assert len(digest) == 32
    assert verifier.verify(one, now + 1000).digest == digest
    # The same account's next licence (the account in these is "test") is another licence.
    following = licence(seed, now_ms=now + 1, expires_ms=now + DAY_MS)
    assert verifier.verify(following, now).digest not in (None, digest)
    # One licence has one digest however its signature is spelled: base64url of 64 bytes
    # leaves four spare bits in the last character, which decode to the same signature.
    signed, signature = one.rsplit(".", 1)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    spellings = [
        f"{signed}.{signature[:-1]}{last}"
        for last in alphabet
        if last != signature[-1] and from_b64url(signature[:-1] + last) == from_b64url(signature)
    ]
    assert len(spellings) == 15
    assert {verifier.verify(spelling, now).digest for spelling in spellings} == {digest}
    # Keyed: without the server's key, a licence does not give its digest.
    other = Ed25519LicenceVerifier(public, digest_key=b"another-server-" + b"k" * 32)
    assert other.verify(one, now).digest not in (None, digest)
    assert hashlib.sha256(b"sync-licence\x1f" + signed.encode()).digest() != digest


async def test_one_licence_holds_so_many_spaces(make_sync: MakeSync) -> None:
    """What the review found: one licence made five spaces for five keys. Now it holds as
    many as the setting says, a deleted one gives its place back, and a refusal writes
    nothing."""
    sync = await make_sync(group_sync_spaces_per_licence=3)
    token = sync.licence()
    owners = [new_member() for _ in range(3)]
    spaces = []
    for owner in owners:
        made, space = await _make(sync, token, owner)
        assert made.status == 201, made.data
        spaces.append(space)
    assert await _licence_spaces(sync, token) == 3

    before = {table: await sync.count(table) for table in (SyncSpace, SyncMember, SyncNonce)}
    refused, space = await _make(sync, token)
    assert (refused.status, refused.data) == (409, {"error": "too_many_spaces"})
    assert await sync.rows(space) == {"spaces": 0, "members": 0, "batches": 0}
    assert before == {
        table: await sync.count(table) for table in (SyncSpace, SyncMember, SyncNonce)
    }

    # Another licence has room of its own.
    other = sync.licence(lasts_ms=200 * DAY_MS)
    assert (await _make(sync, other))[0].status == 201
    assert (await _licence_spaces(sync, token), await _licence_spaces(sync, other)) == (3, 1)

    # Deleting a space gives its place back.
    deleted = await sync.call(owners[0], "DELETE", f"/v1/spaces/{spaces[0]}")
    assert deleted.status == 200
    assert await _licence_spaces(sync, token) == 2
    assert (await _make(sync, token))[0].status == 201
    assert await _licence_spaces(sync, token) == await _held_by(sync, token) == 3


async def test_renewing_moves_a_space_to_the_new_licence(make_sync: MakeSync) -> None:
    sync = await make_sync(group_sync_spaces_per_licence=2)
    owner = new_member()
    first = sync.licence(lasts_ms=30 * DAY_MS)
    made, space = await _make(sync, first, owner)
    assert made.status == 201
    renew = f"/v1/spaces/{space}/licence"

    # A licence that moves "valid until" on takes the space over.
    second = sync.licence(lasts_ms=365 * DAY_MS)
    renewed = await sync.call(owner, "PUT", renew, body={"licence": second})
    assert (renewed.status, renewed.data) == (200, {"validUntil": sync.clock.ms + 365 * DAY_MS})
    assert (await _licence_spaces(sync, first), await _licence_spaces(sync, second)) == (0, 1)
    assert await _held_by(sync, second) == 1

    # The same one again, or one that does not move "valid until", changes nothing.
    for token in (second, first):
        again = await sync.call(owner, "PUT", renew, body={"licence": token})
        assert (again.status, again.data["validUntil"]) == (200, sync.clock.ms + 365 * DAY_MS)
    assert (await _licence_spaces(sync, first), await _licence_spaces(sync, second)) == (0, 1)

    # A licence with no room left does not take it: the space stays as it was.
    full = sync.licence(lasts_ms=400 * DAY_MS)
    for _ in range(2):
        assert (await _make(sync, full))[0].status == 201
    refused = await sync.call(owner, "PUT", renew, body={"licence": full})
    assert (refused.status, refused.data) == (409, {"error": "too_many_spaces"})
    status = await sync.call(owner, "GET", f"/v1/spaces/{space}")
    assert status.data["validUntil"] == sync.clock.ms + 365 * DAY_MS
    assert (await _licence_spaces(sync, second), await _licence_spaces(sync, full)) == (1, 2)

    # A licence's row goes once it has run out and holds no space, and not before.
    assert (await _purge(sync, days=0)).sync_licences == 0
    assert await _licence_spaces(sync, first) == 0
    assert (await _purge(sync, days=32)).sync_licences == 1
    assert await _licence_spaces(sync, first) is None
    assert await _licence_spaces(sync, second) == 1


async def test_a_full_space_takes_no_more_batches_and_pulls_go_on(make_sync: MakeSync) -> None:
    sync = await make_sync(group_sync_max_space_batches=3)
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    ids = [random_id() for _ in range(3)]
    for batch_id in ids:
        assert (await sync.push(owner, space, padded(1024), batch_id, jane.key)).status == 201
    assert await _stored(sync, space) == (3, 3 * 1024)

    over = await sync.push(owner, space, padded(1024), to=jane.key)
    assert (over.status, over.data) == (409, {"error": "storage_full"})
    # The same batch again adds nothing, so it still gets its cursor.
    again = await sync.push(owner, space, padded(1024), ids[0], jane.key)
    assert (again.status, again.data["duplicate"]) == (200, True)
    # Pulls go on, and nothing of the refused push is left behind.
    pulled = await sync.pull(jane, space)
    assert (pulled.status, len(pulled.data["batches"])) == (200, 3)
    assert await sync.count(SyncPendingBlob) == 0
    assert await _stored(sync, space) == await _counted(sync, space) == (3, 3 * 1024)


async def test_a_space_holds_so_many_bytes_and_what_everyone_pulled_makes_room(
    make_sync: MakeSync,
) -> None:
    """Over half of a cap, the purge does not wait 90 days for batches everyone has pulled,
    so a space that is used fills only with what members still have to pull."""
    sync = await make_sync(group_sync_max_space_bytes=MAX_BATCH_BYTES, **MANY_AT_ONCE)
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    for fill in (1, 2):
        pushed = await sync.push(owner, space, padded(MAX_BATCH_BYTES // 2, fill), to=jane.key)
        assert pushed.status == 201
    over = await sync.push(owner, space, padded(1024), to=jane.key)
    assert (over.status, over.error) == (409, "storage_full")

    # Jane has not pulled them yet: nothing goes, however full.
    assert (await _purge(sync)).sync_batches == 0
    kept, _ = await _phone(sync, jane, space, 0)
    await sync.pull(jane, space, kept)  # which says she holds them
    assert (await _purge(sync)).sync_batches == 2
    assert await _stored(sync, space) == await _counted(sync, space) == (0, 0)
    assert (await sync.push(owner, space, padded(1024), to=jane.key)).status == 201


async def test_a_space_under_half_its_caps_keeps_pulled_batches_their_90_days(
    sync: Sync,
) -> None:
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner)
    await sync.add(owner, space, jane)
    assert (await sync.push(owner, space, padded(1024), to=jane.key)).status == 201
    kept, _ = await _phone(sync, jane, space, 0)
    await sync.pull(jane, space, kept)
    assert (await _purge(sync, days=89)).sync_batches == 0
    assert (await _purge(sync, days=91)).sync_batches == 1
    assert await _stored(sync, space) == (0, 0)


async def test_batches_for_a_member_who_never_pulls_go_and_they_are_told(sync: Sync) -> None:
    owner, jane, otieno = new_member(), new_member(), new_member()
    space = await sync.new_space(owner, lasts_ms=400 * DAY_MS)
    await sync.add(owner, space, jane)
    await sync.add(owner, space, otieno)
    start = await sync.first(space)
    for to in (jane.key, otieno.key, None):
        assert (await sync.push(owner, space, padded(1024), to=to)).status == 201
    kept, _ = await _phone(sync, jane, space, 0)
    await sync.pull(jane, space, kept)

    # 91 days on, Otieno is not absent yet: what he has to pull waits for him.
    result = await _purge(sync, days=91)
    assert (result.sync_batches, result.sync_missed) == (1, 0)
    # 181 days after he was added, he is: his batch and the one for everyone go.
    result = await _purge(sync, days=181)
    assert (result.sync_batches, result.sync_missed) == (2, 2)
    assert await _stored(sync, space) == (0, 0)

    # His next pull says he missed updates, and brings what came since.
    sync.clock.ms += 182 * DAY_MS
    assert (await sync.push(owner, space, padded(1024, 9), to=otieno.key)).status == 201
    told = await sync.pull(otieno, space)
    assert (told.data["missed"], steps(told, start)) == (True, [4])
    # A lost answer, or a second phone, is told again; past it, it is not said.
    assert (await sync.pull(otieno, space)).data["missed"] is True
    after = await sync.pull(otieno, space, told.data["next"])
    assert (after.data["missed"], after.data["batches"]) == (False, [])
    # Nobody else missed anything.
    assert (await sync.pull(jane, space, kept)).data["missed"] is False


async def test_a_batch_another_member_still_needs_is_kept(sync: Sync) -> None:
    """Otieno never pulls; Jane does, but has not pulled past the batch yet (her phone
    kept failing). It stays for her, and goes only once she has it."""
    owner, jane, otieno = new_member(), new_member(), new_member()
    space = await sync.new_space(owner, lasts_ms=400 * DAY_MS)
    await sync.add(owner, space, jane)
    await sync.add(owner, space, otieno)
    assert (await sync.push(owner, space, padded(1024))).status == 201  # for everyone

    sync.clock.ms += 175 * DAY_MS
    seen = await sync.pull(jane, space)  # from the start: she holds nothing yet
    assert len(seen.data["batches"]) == 1
    sync.clock.ms += 6 * DAY_MS
    assert (await _purge(sync)).sync_batches == 0
    await sync.pull(jane, space, seen.data["next"])
    result = await _purge(sync)
    assert (result.sync_batches, result.sync_missed) == (1, 1)
    assert (await sync.pull(otieno, space)).data["missed"] is True
    assert (await sync.pull(jane, space, seen.data["next"])).data["missed"] is False


async def test_a_member_who_pulls_is_not_absent(sync: Sync) -> None:
    owner, jane = new_member(), new_member()
    space = await sync.new_space(owner, lasts_ms=400 * DAY_MS)
    await sync.add(owner, space, jane)
    start = await sync.first(space)
    assert (await sync.push(owner, space, padded(1024), to=jane.key)).status == 201
    # She pulls on day 100 but her phone never keeps the cursor: she still syncs.
    sync.clock.ms += 100 * DAY_MS
    assert steps(await sync.pull(jane, space), start) == [1]
    async with sync.maker() as session:
        day = await session.scalar(select(SyncMember.pulled_on).where(SyncMember.key == jane.key))
    assert day == sync.clock.ms - sync.clock.ms % DAY_MS  # only the day is kept
    sync.clock.ms += 100 * DAY_MS
    assert (await _purge(sync)).sync_batches == 0
    assert steps(await sync.pull(jane, space), start) == [1]


class _HeldStore:
    """The blob store, with every object read held until ``gate`` is set."""

    def __init__(self, inner: BlobStore, gate: asyncio.Event) -> None:
        self.inner = inner
        self.gate = gate

    async def open(self, key: str) -> AsyncIterator[bytes]:
        await self.gate.wait()
        return await self.inner.open(key)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


async def test_only_so_many_pulls_go_on_at_once(make_sync: MakeSync) -> None:
    sync = await make_sync(group_sync_pulls_per_key=1, group_sync_pulls_per_instance=2)
    state = sync.app.state.group_sync
    owner, jane, otieno = new_member(), new_member(), new_member()
    space = await sync.new_space(owner)
    for member in (jane, otieno):
        await sync.add(owner, space, member)
        assert (await sync.push(owner, space, padded(1024), to=member.key)).status == 201
    working = sync.app.state.blob_store
    gate = asyncio.Event()
    sync.app.state.blob_store = _HeldStore(working, gate)

    async def places(count: int) -> None:
        for _ in range(200):
            if len(state.pulls) == count:
                return
            await asyncio.sleep(0.02)
        raise AssertionError(f"{len(state.pulls)} pulls going on, not {count}")

    try:
        janes = asyncio.create_task(sync.pull(jane, space))
        await places(1)
        # The same key has no second place; another key has one.
        busy = await sync.pull(jane, space)
        assert (busy.status, busy.data) == (503, {"error": "busy"})
        otienos = asyncio.create_task(sync.pull(otieno, space))
        await places(2)
        # The instance has none left, for anyone.
        assert (await sync.pull(owner, space)).error == "busy"
        # What is not a pull is not held up.
        assert (await sync.call(owner, "GET", f"/v1/spaces/{space}")).status == 200
        assert (await sync.push(jane, space, padded(1024))).status == 201
        assert (await sync.client.get("/health")).status_code == 200
        # A refused pull wrote nothing: the same signed request is taken once there is room.
        gate.set()
        answers = await asyncio.gather(janes, otienos)
        assert [len(a.data["batches"]) for a in answers] == [1, 1]
        assert len(state.pulls) == 0
        copy = await sync.client.get(f"/v1/spaces/{space}/batches?since=0", headers=busy.signed)
        assert copy.status_code == 200
    finally:
        sync.app.state.blob_store = working

    # A pull that fails gives its place back.
    class Broken(MemoryBlobStore):
        async def open(self, key: str) -> AsyncIterator[bytes]:
            raise OSError("store unavailable")

    sync.app.state.blob_store = Broken()
    try:
        assert (await sync.pull(jane, space)).status == 500
    finally:
        sync.app.state.blob_store = working
    assert len(state.pulls) == 0


async def test_a_dropped_lost_batch_comes_off_the_count_and_is_told(sync: Sync) -> None:
    owner, jane = new_member(), new_member()
    space = random_id()
    start = await _made(sync, owner, jane, space, 4)
    await sync.store.delete((await sync.object_keys(space))[1])
    async with sync.maker() as session:
        dropped = await repair.lost_batches(session, sync.store, drop=True)
    assert dropped.dropped == 1
    assert await _stored(sync, space) == await _counted(sync, space) == (3, 3 * 1024)
    # Her phone, stopped before it, is told it missed an update, and carries on.
    told = await sync.pull(jane, space, start + 1)
    assert (told.data["missed"], steps(told, start)) == (True, [3, 4])
    assert (await sync.pull(jane, space, told.data["next"])).data["missed"] is False


def test_the_quota_settings_are_checked(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    assert (
        settings.group_sync_spaces_per_licence,
        settings.group_sync_max_space_batches,
        settings.group_sync_max_space_bytes,
        settings.group_sync_pulls_per_key,
        settings.group_sync_pulls_per_instance,
        settings.retention_sync_absent_member_days,
    ) == (10, 20_000, 256 * 1024 * 1024, 2, 8, 180)
    # A space can always take the largest batch.
    with pytest.raises(ValidationError):
        make_settings(tmp_path, group_sync_max_space_bytes=MAX_BATCH_BYTES - 1)
    for name in ("group_sync_spaces_per_licence", "group_sync_pulls_per_instance"):
        with pytest.raises(ValidationError):
            make_settings(tmp_path, **{name: 0})


@pytest.mark.parametrize("backend", BACKENDS)
async def test_the_migration_counts_what_spaces_already_store(backend: str, tmp_path: Path) -> None:
    url = POSTGRES_URL if backend == "postgres" else f"sqlite+aiosqlite:///{tmp_path / 'q.db'}"
    assert url is not None
    engine = create_engine(url)
    space, empty, key = random_id(), random_id(), "k" * 43
    try:
        await upgrade_to_head(engine, ALEMBIC_INI)
        async with engine.begin() as connection:
            await connection.run_sync(_downgrade, "0010")
        async with engine.begin() as connection:
            for made in (space, empty):
                await connection.execute(
                    text(
                        "INSERT INTO sync_spaces (id, owner_key, valid_until, first_cursor, "
                        "last_cursor) VALUES (:id, :key, 1, 0, 3)"
                    ),
                    {"id": made, "key": key},
                )
            await connection.execute(
                text(
                    "INSERT INTO sync_members (space_id, key, added_at, acked) "
                    "VALUES (:id, :key, 1, 0)"
                ),
                {"id": space, "key": key},
            )
            for cursor, size in ((1, 1024), (2, 2048), (3, 4096)):
                await connection.execute(
                    text(
                        "INSERT INTO sync_batches (space_id, cursor, batch_id, author, size, "
                        "hash, at, object_key) VALUES (:id, :cursor, :batch, :key, :size, "
                        "'h', 1, :object)"
                    ),
                    {
                        "id": space,
                        "cursor": cursor,
                        "batch": random_id(),
                        "key": key,
                        "size": size,
                        "object": f"sync/{secrets.token_hex(16)}",
                    },
                )
        await upgrade_to_head(engine, ALEMBIC_INI)
        async with create_sessionmaker(engine)() as session:
            counts = {
                row.id: (row.stored_batches, row.stored_bytes, row.licence)
                for row in await session.execute(
                    select(
                        SyncSpace.id,
                        SyncSpace.stored_batches,
                        SyncSpace.stored_bytes,
                        SyncSpace.licence,
                    ).where(SyncSpace.id.in_([space, empty]))
                )
            }
            member = (
                await session.execute(
                    select(SyncMember.pulled_on, SyncMember.missed_upto).where(
                        SyncMember.space_id == space
                    )
                )
            ).one()
        assert counts == {space: (3, 7168, None), empty: (0, 0, None)}
        assert tuple(member) == (0, 0)
    finally:
        async with create_sessionmaker(engine)() as session:
            for table in (SyncBatch, SyncMember):
                await session.execute(delete(table).where(table.space_id.in_([space, empty])))
            await session.execute(delete(SyncSpace).where(SyncSpace.id.in_([space, empty])))
            await session.commit()
        await engine.dispose()


# ------------------------------------------------- quotas with several instances (Postgres)


@postgres_only
async def test_spaces_made_at_once_with_one_licence_stay_within_its_count(
    make_sync: MakeSync,
) -> None:
    one = await make_sync(group_sync_spaces_per_licence=3, **MANY_AT_ONCE)
    two = await make_sync(group_sync_spaces_per_licence=3, **MANY_AT_ONCE)
    token = one.licence()
    made = await asyncio.gather(*(_make(one if n % 2 else two, token) for n in range(12)))
    answers = sorted((result.status, result.error) for result, _ in made)
    assert answers == [(201, None)] * 3 + [(409, "too_many_spaces")] * 9
    assert await _licence_spaces(one, token) == await _held_by(one, token) == 3


@postgres_only
async def test_pushes_at_once_stay_within_a_spaces_caps(make_sync: MakeSync) -> None:
    limits = {
        "group_sync_key_pushes_per_minute": 10_000,
        "group_sync_key_requests_per_minute": 10_000,
        **MANY_AT_ONCE,
    }
    # By batches, then by bytes.
    for caps, size, fits in (
        ({"group_sync_max_space_batches": 5}, 1024, 5),
        ({"group_sync_max_space_bytes": MAX_BATCH_BYTES}, MAX_BATCH_BYTES // 4, 4),
    ):
        one = await make_sync(**limits, **caps)
        two = await make_sync(**limits, **caps)
        owner, jane = new_member(), new_member()
        space = await one.new_space(owner)
        await one.add(owner, space, jane)
        pushes = [
            (one if n % 2 else two).push(owner if n % 3 else jane, space, padded(size, n))
            for n in range(16)
        ]
        results = await asyncio.gather(*pushes)
        answers = sorted((r.status, r.error) for r in results)
        assert answers == [(201, None)] * fits + [(409, "storage_full")] * (16 - fits)
        assert await _stored(one, space) == await _counted(one, space) == (fits, fits * size)
        assert await one.count(SyncPendingBlob) == 0


@postgres_only
async def test_licence_counts_hold_while_spaces_are_made_renewed_and_deleted_at_once(
    make_sync: MakeSync,
) -> None:
    one = await make_sync(group_sync_spaces_per_licence=4, **MANY_AT_ONCE)
    two = await make_sync(group_sync_spaces_per_licence=4, **MANY_AT_ONCE)
    old = one.licence(lasts_ms=30 * DAY_MS)
    new = one.licence(lasts_ms=365 * DAY_MS)
    owners = [new_member() for _ in range(3)]
    spaces = []
    for owner in owners:
        made, space = await _make(one, old, owner)
        assert made.status == 201
        spaces.append(space)

    async def renew(sync: Sync, owner: Member, space: str) -> Result:
        return await sync.call(owner, "PUT", f"/v1/spaces/{space}/licence", body={"licence": new})

    async def remove(sync: Sync, owner: Member, space: str) -> Result:
        return await sync.call(owner, "DELETE", f"/v1/spaces/{space}")

    async def make(sync: Sync, token: str) -> Result:
        return (await _make(sync, token))[0]

    onto_new = [
        renew(one, owners[0], spaces[0]),
        renew(two, owners[1], spaces[1]),
        make(one, new),
        make(two, new),
        make(one, new),
    ]
    others = [remove(two, owners[2], spaces[2]), make(one, old), make(two, old)]
    results = await asyncio.gather(*onto_new, *others)
    # Five tried to go onto the new licence, which holds four.
    assert sum(r.status in (200, 201) for r in results[:5]) == 4
    assert [r.error for r in results[:5] if r.status == 409] == ["too_many_spaces"]
    assert [r.status for r in results[5:]] == [200, 201, 201]
    for token in (old, new):
        assert await _licence_spaces(one, token) == await _held_by(one, token)
    assert await _licence_spaces(one, new) == 4


@postgres_only
async def test_the_counts_hold_while_the_purge_deletes_and_pushes_come_in(
    make_sync: MakeSync,
) -> None:
    limits = {
        "group_sync_key_pushes_per_minute": 10_000,
        "group_sync_key_requests_per_minute": 10_000,
        "group_sync_max_space_batches": 40,
        **MANY_AT_ONCE,
    }
    one = await make_sync(**limits)
    two = await make_sync(**limits)
    owner, jane = new_member(), new_member()
    space = await one.new_space(owner)
    await one.add(owner, space, jane)
    for n in range(25):
        assert (await one.push(owner, space, padded(1024, n), to=jane.key)).status == 201
    kept, _ = await _phone(one, jane, space, 0)
    await one.pull(jane, space, kept)

    pushes = [two.push(owner, space, padded(2048, n), to=jane.key) for n in range(10)]
    purged, pushed = await asyncio.gather(_purge(one), asyncio.gather(*pushes))
    assert [p.status for p in pushed] == [201] * 10
    assert purged.sync_batches == 25
    assert await _stored(one, space) == await _counted(one, space) == (10, 10 * 2048)
