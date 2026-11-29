"""Finding and dropping batches whose object the blob store no longer has.

A pull never skips such a batch (the phone would never get it, and nobody would know): it
answers with a server error and logs ``sync.error`` with ``kind=ObjectMissingError``, each
time that member's phone syncs. That is for a person to look at, because the usual cause is
not a lost object but the server reading another store than the one the batches were
written to. ``ngome-purge lost-batches`` counts them; with ``--drop`` it deletes their rows,
after which the member's phone carries on from the next batch.
"""

from dataclasses import dataclass

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from ngome.core.logging import get_logger
from ngome.groupsync.models import SyncBatch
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
        for start in range(0, len(lost), _PAGE):
            await session.execute(
                delete(SyncBatch).where(SyncBatch.object_key.in_(lost[start : start + _PAGE]))
            )
        await session.commit()
        dropped = len(lost)
    result = LostBatches(checked=checked, lost=len(lost), dropped=dropped)
    log.info("sync.lost_batches", checked=checked, lost=len(lost), dropped=dropped)
    return result
