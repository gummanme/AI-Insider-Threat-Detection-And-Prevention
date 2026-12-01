"""SOC operator MFA (Phase D3.3a): TOTP secrets (encrypted), recovery codes, enrollment codes. Additive only:
three new tables; no existing table, row or column is changed. Downgrade drops only these tables.

Revision ID: 0007_soc_mfa
Revises: 0006_risk_history
"""

from alembic import op
import sqlalchemy as sa


revision = "0007_soc_mfa"
down_revision = "0006_risk_history"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "soc_operator_mfa",
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("secret_kid", sa.String(length=16), nullable=True),
        sa.Column("secret_enc", sa.String(length=512), nullable=True),
        sa.Column("enrolled_at", sa.DateTime(), nullable=True),
        sa.Column("last_used_step", sa.Integer(), nullable=True),
        sa.Column("reset_at", sa.DateTime(), nullable=True),
        sa.Column("reset_by", sa.String(length=64), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(["username"], ["soc_operators.username"]),
        sa.PrimaryKeyConstraint("username"),
    )
    op.create_table(
        "soc_recovery_codes",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("batch", sa.String(length=32), nullable=False),
        sa.Column("code_kid", sa.String(length=16), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["username"], ["soc_operators.username"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_soc_recovery_codes_username", "soc_recovery_codes", ["username"])
    op.create_index("ux_soc_recovery_codes_hash", "soc_recovery_codes", ["username", "code_hash"], unique=True)
    op.create_table(
        "soc_mfa_enrollments",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("token_kid", sa.String(length=16), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("issued_by", sa.String(length=64), nullable=False),
        sa.Column("issued_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=False),
        sa.Column("used_at", sa.DateTime(), nullable=True),
        sa.Column("revoked_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["username"], ["soc_operators.username"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_soc_mfa_enrollments_username", "soc_mfa_enrollments", ["username"])
    op.create_index("ux_soc_mfa_enrollments_hash", "soc_mfa_enrollments", ["token_hash"], unique=True)


def downgrade() -> None:
    op.drop_index("ux_soc_mfa_enrollments_hash", table_name="soc_mfa_enrollments")
    op.drop_index("ix_soc_mfa_enrollments_username", table_name="soc_mfa_enrollments")
    op.drop_table("soc_mfa_enrollments")
    op.drop_index("ux_soc_recovery_codes_hash", table_name="soc_recovery_codes")
    op.drop_index("ix_soc_recovery_codes_username", table_name="soc_recovery_codes")
    op.drop_table("soc_recovery_codes")
    op.drop_table("soc_operator_mfa")
