"""Detection model registry and shadow scores (Phase B). Additive only: no existing table is changed.

Revision ID: 0004_detection_shadow
Revises: 0003_identity_login_history
"""

from alembic import op
import sqlalchemy as sa


revision = "0004_detection_shadow"
down_revision = "0003_identity_login_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "detection_model_versions",
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("algorithm", sa.String(length=128), nullable=False),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("mode", sa.String(length=16), nullable=False),
        sa.Column("registered_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("version"),
    )
    op.create_table(
        "shadow_scores",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("session_id", sa.String(length=64), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("device_id", sa.String(length=32), nullable=False),
        sa.Column("session_start", sa.DateTime(), nullable=True),
        sa.Column("session_end", sa.DateTime(), nullable=True),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("risk", sa.Float(), nullable=False),
        sa.Column("would_alert", sa.Boolean(), nullable=False),
        sa.Column("would_tier", sa.String(length=32), nullable=False),
        sa.Column("would_threat_type", sa.String(length=128), nullable=False),
        sa.Column("would_actions", sa.JSON(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("scored_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ux_shadow_scores_session_version", "shadow_scores", ["session_id", "model_version"], unique=True)
    op.create_index("ix_shadow_scores_user", "shadow_scores", ["user_id"])
    op.create_index("ix_shadow_scores_alert", "shadow_scores", ["model_version", "would_alert"])


def downgrade() -> None:
    op.drop_index("ix_shadow_scores_alert", table_name="shadow_scores")
    op.drop_index("ix_shadow_scores_user", table_name="shadow_scores")
    op.drop_index("ux_shadow_scores_session_version", table_name="shadow_scores")
    op.drop_table("shadow_scores")
    op.drop_table("detection_model_versions")
