"""Retention: delete sign-in data once it is past the period we promise to keep it.

Run daily from cron, a systemd timer or a Kubernetes CronJob with ``ngome-purge`` (see the
README). The same run retries backup objects still queued for deletion, deletes counting
digests and keys whose day or month has closed, old crash reports and groups, and expired
admin sessions (ADR 0024). For group sync (decisions 0035 and 0038) it deletes old nonces,
batches every member has pulled past once they are old enough (at once in a space that
stores more than half of what it may), batches kept for members absent too long, objects
left by pushes that died, and the rows of licences that ran out and hold no space.

``ngome-purge lost-batches`` is not part of the daily run: it counts the synced batches whose
object the blob store no longer has, and with ``--drop`` deletes their rows (see
``ngome.groupsync.repair`` and docs/deploying.md).
"""

import argparse
import asyncio
import dataclasses
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, delete
from sqlalchemy.ext.asyncio import AsyncSession

from ngome.admin.accounts import purge as purge_admin
from ngome.auth.models import AuthEvent, OtpChallenge
from ngome.core.config import Settings, get_settings
from ngome.core.logging import configure_logging, get_logger
from ngome.core.security import utcnow
from ngome.counting.retention import purge_counting
from ngome.crashes.service import purge_crashes
from ngome.db.session import create_engine, create_sessionmaker
from ngome.groupsync import repair as sync_repair
from ngome.groupsync import service as group_sync
from ngome.vault.service import SWEEP_BATCH, sweep_deletions
from ngome.vault.storage import BlobStore, build_blob_store

log = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class PurgeResult:
    otp_challenges: int
    auth_events: int
    blobs_deleted: int = 0
    blobs_failed: int = 0
    count_digests: int = 0
    count_keys: int = 0
    count_daily_rows: int = 0
    crash_reports: int = 0
    crash_groups: int = 0
    admin_rows: int = 0
    sync_batches: int = 0
    sync_nonces: int = 0
    sync_orphans: int = 0
    sync_missed: int = 0
    sync_licences: int = 0


async def purge_expired(
    session: AsyncSession, settings: Settings, *, now: datetime | None = None
) -> PurgeResult:
    """Delete one-time codes and sign-in events older than their retention periods."""
    now = now or utcnow()
    otp_cutoff = now - timedelta(hours=settings.retention_otp_challenge_hours)
    event_cutoff = now - timedelta(days=settings.retention_auth_event_days)

    otp = await session.execute(delete(OtpChallenge).where(OtpChallenge.expires_at < otp_cutoff))
    events = await session.execute(delete(AuthEvent).where(AuthEvent.created_at < event_cutoff))
    await session.commit()
    counting = await purge_counting(session, settings, now=now)
    crash_reports, crash_groups = await purge_crashes(session, settings, today=now.date())
    admin_rows = await purge_admin(session, settings, now=now)
    # Rows go now; their objects join the deletion queue that run() sweeps next.
    sync = await group_sync.purge(
        session,
        now_ms=int(now.timestamp() * 1000),
        min_keep_ms=_ms(timedelta(days=settings.retention_sync_batch_days)),
        absent_ms=_ms(timedelta(days=settings.retention_sync_absent_member_days)),
        max_space_batches=settings.group_sync_max_space_batches,
        max_space_bytes=settings.group_sync_max_space_bytes,
    )
    result = PurgeResult(
        otp_challenges=cast(CursorResult[Any], otp).rowcount,
        auth_events=cast(CursorResult[Any], events).rowcount,
        count_digests=counting.digests,
        count_keys=counting.keys,
        count_daily_rows=counting.daily_rows,
        crash_reports=crash_reports,
        crash_groups=crash_groups,
        admin_rows=admin_rows,
        sync_batches=sync.batches,
        sync_nonces=sync.nonces,
        sync_orphans=sync.orphans,
        sync_missed=sync.missed,
        sync_licences=sync.licences,
    )
    log.info("retention.purged", **dataclasses.asdict(result))
    return result


def _ms(period: timedelta) -> int:
    return int(period.total_seconds() * 1000)


async def sweep_all_deletions(
    session: AsyncSession, store: BlobStore, *, max_batches: int = 100
) -> tuple[int, int]:
    """Work through the blob deletion queue in batches. Returns ``(deleted, failed)``.

    Stops at the first batch with a failure: failed keys stay at the head of the queue, so
    another batch would only retry them.
    """
    deleted = failed = 0
    for _ in range(max_batches):
        done, failures = await sweep_deletions(session, store, limit=SWEEP_BATCH)
        deleted += done
        failed += failures
        if failures or done < SWEEP_BATCH:
            break
    return deleted, failed


async def run(settings: Settings) -> PurgeResult:
    engine = create_engine(settings.database_url)
    sessionmaker = create_sessionmaker(engine)
    store = build_blob_store(settings, sessionmaker)
    try:
        async with sessionmaker() as session:
            result = await purge_expired(session, settings)
            deleted, failed = await sweep_all_deletions(session, store)
        return dataclasses.replace(result, blobs_deleted=deleted, blobs_failed=failed)
    finally:
        await store.aclose()
        await engine.dispose()


async def run_lost_batches(
    settings: Settings, *, drop: bool, even_if_most: bool
) -> sync_repair.LostBatches:
    engine = create_engine(settings.database_url)
    sessionmaker = create_sessionmaker(engine)
    store = build_blob_store(settings, sessionmaker)
    try:
        async with sessionmaker() as session:
            return await sync_repair.lost_batches(
                session, store, drop=drop, even_if_most=even_if_most
            )
    finally:
        await store.aclose()
        await engine.dispose()


def main(argv: list[str] | None = None) -> None:
    """Entry point for ``ngome-purge``. Exits non-zero if the purge fails or a queued backup
    object could not be deleted (it stays queued for the next run).

    ``ngome-purge lost-batches`` instead counts the synced batches whose object is gone, and
    with ``--drop`` deletes their rows. It exits with 2, having deleted nothing, when more
    than half are missing: that is what reading the wrong blob store looks like.
    """
    parser = argparse.ArgumentParser(prog="ngome-purge", description="The daily retention purge.")
    commands = parser.add_subparsers(dest="command")
    lost = commands.add_parser(
        "lost-batches", help="count synced batches whose object is gone; --drop deletes their rows"
    )
    lost.add_argument("--drop", action="store_true", help="delete the rows of the lost batches")
    lost.add_argument(
        "--even-if-most",
        action="store_true",
        help="drop even when more than half are missing (only once the store is known right)",
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging(settings.log_level, json=settings.log_json)
    if args.command == "lost-batches":
        try:
            asyncio.run(run_lost_batches(settings, drop=args.drop, even_if_most=args.even_if_most))
        except sync_repair.WrongStoreError:
            sys.stderr.write(
                "More than half the batches have no object. Check NGOME_VAULT_BLOB_STORE and "
                "its settings before anything else: nothing was deleted.\n"
            )
            sys.exit(2)
        return
    result = asyncio.run(run(settings))
    if result.blobs_failed:
        sys.exit(1)
