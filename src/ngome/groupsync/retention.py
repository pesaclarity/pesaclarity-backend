"""Which batches may go (decisions 0033, 0035 and 0038).

A batch is deleted once every member it is for has pulled past it, and only when it is at
least 90 days old. A member who has not pulled for a long time (180 days) is absent: a batch
is not kept for them past its 90 days, but one is never deleted while a member who is not
absent still has to pull it. An absent member whose batch goes missed it, and is told at
their next pull. In a space that stores more than half of what it may, the 90 days do not
apply, so the batches everyone has pulled make room at once.
"""

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass

MIN_KEEP_MS = 90 * 24 * 60 * 60_000
ABSENT_MS = 180 * 24 * 60 * 60_000


@dataclass(frozen=True, slots=True)
class BatchRow:
    cursor: int
    id: str
    author: str
    recipient: str | None
    at: int


def readers(batch: BatchRow, acked: Mapping[str, int]) -> list[str]:
    """The current members who are to pull ``batch``: its recipient, or for a batch for
    everyone each member but its author. ``acked`` maps each current member key to the
    cursor it has pulled past."""
    if batch.recipient is None:
        return [key for key in acked if key != batch.author]
    if batch.recipient in acked:
        return [batch.recipient]
    return []  # a removed recipient will never pull it


def missed_by(batch: BatchRow, acked: Mapping[str, int]) -> list[str]:
    """The readers who have not pulled past ``batch``: if it goes, they miss it."""
    return [key for key in readers(batch, acked) if acked[key] < batch.cursor]


def expired_batches(
    batches: Iterable[BatchRow],
    acked: Mapping[str, int],
    now_ms: int,
    min_keep_ms: int = MIN_KEEP_MS,
    absent: Collection[str] = (),
) -> list[BatchRow]:
    """The batches that may be deleted: old enough, and pulled past by every reader who is
    not ``absent``."""
    gone = []
    for batch in batches:
        if now_ms - batch.at < min_keep_ms:
            continue
        if all(key in absent for key in missed_by(batch, acked)):
            gone.append(batch)
    return gone
