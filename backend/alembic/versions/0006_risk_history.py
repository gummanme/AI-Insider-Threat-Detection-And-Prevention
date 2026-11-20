"""Risk history (Phase C4): one row per change of an employee's rolling risk. Additive only.

Revision ID: 0006_risk_history
Revises: 0005_incidents
"""

from alembic import op
import sqlalchemy as sa


revision = "0006_risk_history"
down_revision = "0005_incidents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "risk_history",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(), nullable=False),
        sa.Column("risk_before", sa.Float(), nullable=True),
        sa.Column("risk_after", sa.Float(), nullable=False),
        sa.Column("delta", sa.Float(), nullable=True),
        sa.Column("cause", sa.String(length=32), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.Column("alert_risk", sa.Float(), nullable=True),
        sa.Column("actor", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("is_test", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_risk_history_user_ts", "risk_history", ["user_id", "ts"])
    op.create_index("ux_risk_history_alert_cause", "risk_history", ["alert_id", "cause"], unique=True)


def downgrade() -> None:
    op.drop_index("ux_risk_history_alert_cause", table_name="risk_history")
    op.drop_index("ix_risk_history_user_ts", table_name="risk_history")
    op.drop_table("risk_history")
