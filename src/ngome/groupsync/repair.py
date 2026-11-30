"""Finding and dropping batches whose object the blob store no longer has.

A pull never skips such a batch (the phone would never get it, and nobody would know): it
answers with a server error and logs ``sync.error`` with ``kind=ObjectMissingError``, each
time that member's phone syncs. That is for a person to look at, because the usual cause is
not a lost object but the server reading another store than the one the batches were
written to. ``ngome-purge lost-batches`` counts them; with ``--drop`` it deletes their rows,
after which the member's phone carries on from the next batch, and its next pull says it
missed updates (``missed``), as for a batch retention drops for an absent member.
"""

from dataclasses import dataclass

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ngome.core.logging import get_logger
from ngome.groupsync.models import SyncBatch, SyncMember, SyncSpace
from ngome.groupsync.retention import BatchRow
from ngome.groupsync.service import note_missed, uncount
from ngome.vault.storage import BlobNotFoundError, BlobStore

log = get_logger(__name__)

_PAGE = 500


class WrongStoreError(Exception):
    """Most batches have no object: the server is almost surely reading the wrong store."""


@dataclass(frozen=True, slots=True)
class LostBatches:
    checked: int
    lost: int
    dropped: int = 0


async def _has_object(store: BlobStore, key: str) -> bool:
    try:
        chunks = await store.open(key)
    except BlobNotFoundError:
        return False
    # Opened is enough to know; read one chunk and close, so nothing is left held open.
    try:
        async for _ in chunks:
            break
    finally:
        close = getattr(chunks, "aclose", None)
        if close is not None:
            await close()
    return True


async def lost_batches(
    session: AsyncSession, store: BlobStore, *, drop: bool = False, even_if_most: bool = False
) -> LostBatches:
    """Check every batch's object. With ``drop``, delete the rows of those that have none.

    Nothing is dropped when more than half are missing, unless ``even_if_most``: that is
    what the wrong blob store looks like, and dropping then would delete every batch there
    is. Only counts are returned and logged, never a space or a key.
    """
    checked = 0
    lost: list[str] = []
    after = ""
    while True:
        keys = list(
            await session.scalars(
                select(SyncBatch.object_key)
                .where(SyncBatch.object_key > after)
                .order_by(SyncBatch.object_key)
                .limit(_PAGE)
            )
        )
        await session.commit()  # nothing held open while the store is asked
        if not keys:
            break
        after = keys[-1]
        checked += len(keys)
        lost += [key for key in keys if not await _has_object(store, key)]

    dropped = 0
    if drop and lost:
        if 2 * len(lost) > checked and not even_if_most:
            log.error("sync.lost_batches", checked=checked, lost=len(lost), dropped=0)
            raise WrongStoreError
        dropped = await _drop(session, lost)
    result = LostBatches(checked=checked, lost=len(lost), dropped=dropped)
    log.info("sync.lost_batches", checked=checked, lost=len(lost), dropped=dropped)
    return result


async def _drop(session: AsyncSession, lost: list[str]) -> int:
    """Delete the rows of these objects one space at a time, under the space's lock: off
    what the space stores, and noted as missed by the members who had not pulled them."""
    by_space: dict[str, list[str]] = {}
    for start in range(0, len(lost), _PAGE):
        rows = await session.execute(
            select(SyncBatch.space_id, SyncBatch.object_key).where(
                SyncBatch.object_key.in_(lost[start : start + _PAGE])
            )
        )
        for row in rows:
            by_space.setdefault(row.space_id, []).append(row.object_key)
    await session.commit()
    dropped = 0
    for space_id, keys in sorted(by_space.items()):
        locked = await session.scalar(
            select(SyncSpace.id).where(SyncSpace.id == space_id).with_for_update()
        )
        if locked is None:  # deleted meanwhile, with its rows
            await session.rollback()
            continue
        acked = {
            row.key: row.acked
            for row in await session.execute(
                select(SyncMember.key, SyncMember.acked).where(SyncMember.space_id == space_id)
            )
        }
        gone: list[BatchRow] = []
        size = 0
        for start in range(0, len(keys), _PAGE):
            rows = await session.execute(
                delete(SyncBatch)
                .where(
                    SyncBatch.space_id == space_id,
                    SyncBatch.object_key.in_(keys[start : start + _PAGE]),
                )
                .returning(
                    SyncBatch.cursor,
                    SyncBatch.batch_id,
                    SyncBatch.author,
                    SyncBatch.recipient,
                    SyncBatch.at,
                    SyncBatch.size,
                )
            )
            for row in rows:
                gone.append(BatchRow(row.cursor, row.batch_id, row.author, row.recipient, row.at))
                size += row.size
        await uncount(session, space_id, len(gone), size)
        await note_missed(session, space_id, gone, acked)
        await session.commit()
        dropped += len(gone)
    return dropped
