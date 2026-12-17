"""Add persistent checkpoint for incremental NVD synchronization.

Revision ID: 20261216_04
Revises: 20261216_03
Create Date: 2026-12-16
"""

from alembic import op
import sqlalchemy as sa

revision = "20261216_04"
down_revision = "20261216_03"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "collector_states",
        sa.Column("source_key", sa.String(length=40), primary_key=True),
        sa.Column("last_successful_sync_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("collector_states")
