"""Add analysis tracking to collection runs.

Revision ID: 20261217_06
Revises: 20261217_05
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa

revision = "20261217_06"
down_revision = "20261217_05"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "collection_runs",
        sa.Column(
            "records_analyzed",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )
    op.add_column(
        "collection_runs",
        sa.Column(
            "records_analysis_failed",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )


def downgrade() -> None:
    op.drop_column("collection_runs", "records_analysis_failed")
    op.drop_column("collection_runs", "records_analyzed")
