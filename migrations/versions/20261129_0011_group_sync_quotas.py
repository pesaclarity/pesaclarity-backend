"""quotas for group sync: spaces per licence, what a space stores, absent members

A new table counts the spaces each licence holds, keyed by a keyed digest of the licence
(never the licence, its payload or the account id in it). Each space gains the digest of the
licence that holds it (no foreign key: the purge checks that no space holds a licence row it
drops) and counts of the batches and bytes it stores; each member, the day of their last
pull and the highest cursor dropped before they pulled it.

The counts of spaces that are already there are worked out here from their batches. Spaces
made before this hold no licence digest, so they count on no licence until they are renewed.
Every new column has a default, so the release before this one can still write while this
one starts; what it writes in that time is not counted.

Revision ID: 0011
Revises: 0010
Create Date: 2026-11-29 12:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Plain ALTERs, never a copy of a table: on SQLite, dropping a table to copy it would
    # cascade to the batches and members that point at it.
    op.create_table(
        "sync_licences",
        sa.Column("digest", sa.LargeBinary(length=32), nullable=False),
        sa.Column("spaces", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("valid_until", sa.BigInteger(), nullable=False),
        sa.PrimaryKeyConstraint("digest", name=op.f("pk_sync_licences")),
    )
    op.add_column("sync_spaces", sa.Column("licence", sa.LargeBinary(length=32), nullable=True))
    op.add_column(
        "sync_spaces",
        sa.Column("stored_batches", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "sync_spaces",
        sa.Column("stored_bytes", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.create_index(op.f("ix_sync_spaces_licence"), "sync_spaces", ["licence"], unique=False)
    op.add_column(
        "sync_members",
        sa.Column("pulled_on", sa.BigInteger(), nullable=False, server_default="0"),
    )
    op.add_column(
        "sync_members",
        sa.Column("missed_upto", sa.BigInteger(), nullable=False, server_default="0"),
    )

    spaces = sa.table(
        "sync_spaces",
        sa.column("id", sa.String),
        sa.column("stored_batches", sa.Integer),
        sa.column("stored_bytes", sa.BigInteger),
    )
    batches = sa.table(
        "sync_batches", sa.column("space_id", sa.String), sa.column("size", sa.Integer)
    )
    of_space = batches.c.space_id == spaces.c.id
    op.execute(
        spaces.update().values(
            stored_batches=sa.select(sa.func.count())
            .select_from(batches)
            .where(of_space)
            .scalar_subquery(),
            stored_bytes=sa.select(sa.func.coalesce(sa.func.sum(batches.c.size), 0))
            .where(of_space)
            .scalar_subquery(),
        )
    )


def downgrade() -> None:
    op.drop_column("sync_members", "missed_upto")
    op.drop_column("sync_members", "pulled_on")
    op.drop_index(op.f("ix_sync_spaces_licence"), table_name="sync_spaces")
    op.drop_column("sync_spaces", "stored_bytes")
    op.drop_column("sync_spaces", "stored_batches")
    op.drop_column("sync_spaces", "licence")
    op.drop_table("sync_licences")
