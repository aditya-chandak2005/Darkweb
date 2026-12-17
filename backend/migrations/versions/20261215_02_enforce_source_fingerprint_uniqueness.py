"""Enforce source-scoped intelligence fingerprint uniqueness.

Revision ID: 20261215_02
Revises: 20261215_01
Create Date: 2026-12-15
"""

from alembic import op
import sqlalchemy as sa


revision = "20261215_02"
down_revision = "20261215_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    """Add a safe uniqueness invariant without discarding historical evidence."""
    bind = op.get_bind()
    duplicate = (
        bind.execute(
            sa.text(
                """
            SELECT source_id, content_fingerprint, COUNT(*) AS duplicate_count
            FROM intelligence
            GROUP BY source_id, content_fingerprint
            HAVING COUNT(*) > 1
            LIMIT 1
            """
            )
        )
        .mappings()
        .first()
    )
    if duplicate is not None:
        raise RuntimeError(
            "Cannot enforce source-scoped fingerprint uniqueness while duplicate "
            f"evidence exists (source_id={duplicate['source_id']}, "
            f"fingerprint={duplicate['content_fingerprint']}). Resolve it through "
            "the deduplication workflow before upgrading."
        )

    op.create_index(
        "uq_intelligence_source_content_fingerprint",
        "intelligence",
        ["source_id", "content_fingerprint"],
        unique=True,
    )


def downgrade() -> None:
    """Remove only the non-destructive uniqueness index."""
    op.drop_index(
        "uq_intelligence_source_content_fingerprint", table_name="intelligence"
    )
