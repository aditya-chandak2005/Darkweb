"""Add persistent collector execution history.

Revision ID: 20261216_03
Revises: 20261215_02
Create Date: 2026-12-16
"""

from alembic import op
import sqlalchemy as sa

revision = "20261216_03"
down_revision = "20261215_02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "collection_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_key", sa.String(length=40), nullable=False),
        sa.Column("source_id", sa.Integer(), nullable=True),
        sa.Column(
            "trigger", sa.String(length=20), nullable=False, server_default="SCHEDULED"
        ),
        sa.Column(
            "status", sa.String(length=20), nullable=False, server_default="RUNNING"
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("records_received", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("records_inserted", sa.Integer(), nullable=False, server_default="0"),
        sa.Column(
            "records_duplicated", sa.Integer(), nullable=False, server_default="0"
        ),
        sa.Column("records_skipped", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["source_id"], ["sources.id"], ondelete="SET NULL"),
    )
    op.create_index(
        "ix_collection_runs_source_started",
        "collection_runs",
        ["source_key", "started_at"],
    )
    op.create_index(
        "ix_collection_runs_status_started", "collection_runs", ["status", "started_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_collection_runs_status_started", table_name="collection_runs")
    op.drop_index("ix_collection_runs_source_started", table_name="collection_runs")
    op.drop_table("collection_runs")
