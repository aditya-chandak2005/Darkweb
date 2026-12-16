"""Add intelligence versioning for evidence updates.

Revision ID: 20261217_05
Revises: 20261216_04
Create Date: 2026-12-17
"""

from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect


revision = "20261217_05"
down_revision = "20261216_04"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Use batch mode for SQLite to support constraint operations
    with op.batch_alter_table("intelligence", recreate="always") as batch_op:
        # Check if the unique constraint exists and drop it
        bind = op.get_bind()
        insp = inspect(bind)
        constraints = insp.get_unique_constraints("intelligence")
        constraint_names = {c["name"] for c in constraints}

        if "uq_intelligence_source_external_id" in constraint_names:
            batch_op.drop_constraint(
                "uq_intelligence_source_external_id",
                type_="unique"
            )

        # Add version column (default 1 for existing records)
        batch_op.add_column(
            sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1"))
        )

        # Add previous_version_id column with self-referential FK
        batch_op.add_column(
            sa.Column("previous_version_id", sa.Integer(), nullable=True)
        )
        batch_op.create_foreign_key(
            "fk_intelligence_previous_version",
            "intelligence",
            ["previous_version_id"], ["id"],
            ondelete="SET NULL"
        )

        # Add index for version queries (only if it doesn't exist)
        indexes = insp.get_indexes("intelligence")
        if not any(idx["name"] == "ix_intelligence_version" for idx in indexes):
            batch_op.create_index("ix_intelligence_version", ["version"], unique=False)


def downgrade() -> None:
    # Use batch mode for SQLite to support constraint operations
    with op.batch_alter_table("intelligence", recreate="always") as batch_op:
        # Remove indexes
        bind = op.get_bind()
        insp = inspect(bind)
        indexes = insp.get_indexes("intelligence")
        if any(idx["name"] == "ix_intelligence_version" for idx in indexes):
            batch_op.drop_index("ix_intelligence_version")

        # Remove foreign key and columns
        batch_op.drop_constraint("fk_intelligence_previous_version", type_="foreignkey")
        batch_op.drop_column("intelligence", "previous_version_id")
        batch_op.drop_column("intelligence", "version")

        # Re-add the unique constraint
        batch_op.create_unique_constraint(
            "uq_intelligence_source_external_id",
            ["source_id", "external_id"]
        )