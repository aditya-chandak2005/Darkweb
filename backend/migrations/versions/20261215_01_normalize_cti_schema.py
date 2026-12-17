"""Create the normalized CTI persistence schema without losing legacy records.

Revision ID: 20261215_01
Revises:
Create Date: 2026-12-15
"""

from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = "20261215_01"
down_revision = None
branch_labels = None
depends_on = None


SOURCE_TYPES = ("SIMULATED", "API", "PUBLIC_FEED", "INTERNAL")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
PROCESSING_STATUSES = ("NEW", "PROCESSING", "ANALYZED", "ALERTED", "FAILED")
ENTITY_TYPES = (
    "IP_ADDRESS",
    "DOMAIN",
    "URL",
    "EMAIL",
    "PHONE",
    "CRYPTO_WALLET",
    "ORGANIZATION",
    "ALIAS",
)
ALERT_STATUSES = ("NEW", "ACKNOWLEDGED", "ASSIGNED", "RESOLVED")


def _enum(name: str, values: tuple[str, ...]) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True)


def _create_sources_table() -> sa.Table:
    return op.create_table(
        "sources",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=150), nullable=False),
        sa.Column("source_type", _enum("source_type", SOURCE_TYPES), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("source_identifier", sa.String(length=255), nullable=False),
        sa.Column(
            "reliability_score",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("50"),
        ),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("last_collected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "reliability_score >= 0 AND reliability_score <= 100",
            name="ck_sources_reliability_score",
        ),
        sa.UniqueConstraint("source_identifier", name="uq_sources_source_identifier"),
    )


def _create_intelligence_table(table_name: str) -> sa.Table:
    return op.create_table(
        table_name,
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), nullable=False),
        sa.Column("external_id", sa.String(length=255), nullable=True),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("original_content", sa.Text(), nullable=False),
        sa.Column("normalized_content", sa.Text(), nullable=True),
        sa.Column("content_fingerprint", sa.String(length=64), nullable=False),
        sa.Column("threat_type", sa.String(length=100), nullable=True),
        sa.Column(
            "severity",
            _enum("severity", SEVERITIES),
            nullable=False,
            server_default=sa.text("'LOW'"),
        ),
        sa.Column(
            "risk_score", sa.Integer(), nullable=False, server_default=sa.text("0")
        ),
        sa.Column(
            "processing_status",
            _enum("processing_status", PROCESSING_STATUSES),
            nullable=False,
            server_default=sa.text("'NEW'"),
        ),
        sa.Column(
            "collected_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column("analyzed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100", name="ck_intelligence_risk_score"
        ),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["sources.id"],
            name="fk_intelligence_source_id_sources",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "source_id", "external_id", name="uq_intelligence_source_external_id"
        ),
    )


def _create_intelligence_indexes() -> None:
    op.create_index(
        "ix_intelligence_source_id", "intelligence", ["source_id"], unique=False
    )
    op.create_index(
        "ix_intelligence_content_fingerprint",
        "intelligence",
        ["content_fingerprint"],
        unique=False,
    )
    op.create_index(
        "ix_intelligence_processing_status",
        "intelligence",
        ["processing_status"],
        unique=False,
    )
    op.create_index(
        "ix_intelligence_severity", "intelligence", ["severity"], unique=False
    )


def _normalize_content(content: str) -> str:
    return " ".join(content.split())


def _legacy_datetime(value: object, fallback: datetime) -> datetime:
    return value if isinstance(value, datetime) else fallback


def _migrate_legacy_intelligence(bind: sa.Connection, sources: sa.Table) -> None:
    """Copy the original single-table schema into the normalized table.

    The old table is kept intact until every row has been inserted into the new
    table. Invalid historical enum or score values stop the migration before the
    original table is replaced, preventing silent corruption of evidence.
    """
    legacy_table = sa.Table("intelligence", sa.MetaData(), autoload_with=bind)
    legacy_rows = bind.execute(sa.select(legacy_table)).mappings().all()
    replacement_table = _create_intelligence_table("intelligence__replacement")
    source_ids: dict[str, int] = {}
    now = datetime.now(timezone.utc)

    for row in legacy_rows:
        source_name = str(row["source"]).strip() or "Legacy source"
        source_id = source_ids.get(source_name)
        if source_id is None:
            source_identifier = (
                f"legacy:{sha256(source_name.casefold().encode()).hexdigest()[:32]}"
            )
            result = bind.execute(
                sa.insert(sources).values(
                    name=source_name,
                    source_type="INTERNAL",
                    description="Source created while preserving a legacy intelligence record.",
                    source_identifier=source_identifier,
                    reliability_score=50,
                    is_active=True,
                    created_at=now,
                    updated_at=now,
                )
            )
            source_id = int(result.inserted_primary_key[0])
            source_ids[source_name] = source_id

        severity = str(row["severity"]).upper()
        processing_status = str(row["status"]).upper()
        try:
            risk_score = int(row["risk_score"])
        except (TypeError, ValueError) as exc:
            raise RuntimeError(
                f"Legacy intelligence record {row['id']} has a non-integer risk score."
            ) from exc
        if severity not in SEVERITIES:
            raise RuntimeError(
                f"Legacy intelligence record {row['id']} has unsupported severity {severity!r}."
            )
        if processing_status not in PROCESSING_STATUSES:
            raise RuntimeError(
                f"Legacy intelligence record {row['id']} has unsupported status {processing_status!r}."
            )
        if not 0 <= risk_score <= 100:
            raise RuntimeError(
                f"Legacy intelligence record {row['id']} has an out-of-range risk score."
            )

        original_content = str(row["content"])
        normalized_content = _normalize_content(original_content)
        created_at = _legacy_datetime(row["created_at"], now)
        bind.execute(
            sa.insert(replacement_table).values(
                id=row["id"],
                source_id=source_id,
                external_id=None,
                title=row["title"],
                original_content=original_content,
                normalized_content=normalized_content,
                content_fingerprint=sha256(
                    normalized_content.encode("utf-8")
                ).hexdigest(),
                threat_type=row["threat_type"],
                severity=severity,
                risk_score=risk_score,
                processing_status=processing_status,
                collected_at=created_at,
                analyzed_at=None,
                created_at=created_at,
                updated_at=created_at,
            )
        )

    op.drop_table("intelligence")
    op.rename_table("intelligence__replacement", "intelligence")
    _create_intelligence_indexes()


def _create_entities_table() -> None:
    op.create_table(
        "entities",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("entity_type", _enum("entity_type", ENTITY_TYPES), nullable=False),
        sa.Column("entity_value", sa.String(length=500), nullable=False),
        sa.Column("normalized_value", sa.String(length=500), nullable=False),
        sa.Column(
            "confidence", sa.Integer(), nullable=False, server_default=sa.text("50")
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 100", name="ck_entities_confidence"
        ),
        sa.UniqueConstraint(
            "entity_type", "normalized_value", name="uq_entities_type_normalized_value"
        ),
    )


def _create_association_table() -> None:
    op.create_table(
        "intelligence_entities",
        sa.Column("intelligence_id", sa.Integer(), nullable=False),
        sa.Column("entity_id", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(
            ["intelligence_id"],
            ["intelligence.id"],
            name="fk_intelligence_entities_intelligence",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["entity_id"],
            ["entities.id"],
            name="fk_intelligence_entities_entity",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint(
            "intelligence_id", "entity_id", name="pk_intelligence_entities"
        ),
    )
    op.create_index(
        "ix_intelligence_entities_entity_id",
        "intelligence_entities",
        ["entity_id"],
        unique=False,
    )


def _create_threats_table() -> None:
    op.create_table(
        "threats",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("intelligence_id", sa.Integer(), nullable=False),
        sa.Column("threat_category", sa.String(length=100), nullable=False),
        sa.Column("severity", _enum("threat_severity", SEVERITIES), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Integer(), nullable=False),
        sa.Column("target_sector", sa.String(length=100), nullable=True),
        sa.Column("target_name", sa.String(length=255), nullable=True),
        sa.Column("analysis_summary", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100", name="ck_threats_risk_score"
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 100", name="ck_threats_confidence"
        ),
        sa.ForeignKeyConstraint(
            ["intelligence_id"],
            ["intelligence.id"],
            name="fk_threats_intelligence_id_intelligence",
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("intelligence_id", name="uq_threats_intelligence_id"),
    )


def _create_alerts_table() -> None:
    op.create_table(
        "alerts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("threat_id", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", _enum("alert_severity", SEVERITIES), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column(
            "status",
            _enum("alert_status", ALERT_STATUSES),
            nullable=False,
            server_default=sa.text("'NEW'"),
        ),
        sa.Column("assigned_department", sa.String(length=150), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("CURRENT_TIMESTAMP"),
        ),
        sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "risk_score >= 0 AND risk_score <= 100", name="ck_alerts_risk_score"
        ),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["threats.id"],
            name="fk_alerts_threat_id_threats",
            ondelete="RESTRICT",
        ),
    )
    op.create_index("ix_alerts_threat_id", "alerts", ["threat_id"], unique=False)
    op.create_index("ix_alerts_status", "alerts", ["status"], unique=False)
    op.create_index("ix_alerts_severity", "alerts", ["severity"], unique=False)


def upgrade() -> None:
    bind = op.get_bind()
    table_names = set(sa.inspect(bind).get_table_names())

    if "sources" not in table_names:
        sources = _create_sources_table()
    else:
        sources = sa.Table("sources", sa.MetaData(), autoload_with=bind)

    if "intelligence" not in table_names:
        _create_intelligence_table("intelligence")
        _create_intelligence_indexes()
    else:
        legacy_columns = {
            column["name"] for column in sa.inspect(bind).get_columns("intelligence")
        }
        if {"source", "content", "status"}.issubset(legacy_columns):
            _migrate_legacy_intelligence(bind, sources)
        elif "source_id" not in legacy_columns:
            raise RuntimeError(
                "The existing intelligence table is not a recognized DARKWEB schema."
            )

    table_names = set(sa.inspect(bind).get_table_names())
    if "entities" not in table_names:
        _create_entities_table()
    if "intelligence_entities" not in table_names:
        _create_association_table()
    if "threats" not in table_names:
        _create_threats_table()
    if "alerts" not in table_names:
        _create_alerts_table()


def downgrade() -> None:
    raise NotImplementedError(
        "This baseline has no destructive downgrade because it would discard normalized CTI evidence and alerts."
    )
