"""a refresh whose answer was lost can be asked again

A used refresh token remembers the token it was rotated to and how many times that answer
was given again, so a phone that never received it can ask once more with the same two
tokens instead of being signed out. Tokens used before this stay as they were: a second use
of one still signs the device out.

Revision ID: 0010
Revises: 0009
Create Date: 2026-11-28 20:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("refresh_tokens", sa.Column("successor_id", sa.Uuid(), nullable=True))
    op.add_column(
        "refresh_tokens",
        sa.Column("repeats", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("refresh_tokens", "repeats")
    op.drop_column("refresh_tokens", "successor_id")
