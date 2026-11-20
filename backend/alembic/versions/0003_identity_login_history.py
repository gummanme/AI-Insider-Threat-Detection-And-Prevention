"""Employee login history, per-employee devices and the employee_connections view.

Revision ID: 0003_identity_login_history
Revises: 0002_iam_prevention_schema

* org_users gets first_login_at / last_login_at / login_count.
* login_history: every logon/logoff (employee id, timestamp, device id, source).
* user_devices: devices each employee has logged on to, with first/last seen and counts.
* employee_connections (view): who is connected to whom - shared devices, supervisor, direct reports.
  A view, so it can never drift from the underlying tables.
"""

from alembic import op
import sqlalchemy as sa


revision = "0003_identity_login_history"
down_revision = "0002_iam_prevention_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("org_users", sa.Column("first_login_at", sa.DateTime(), nullable=True))
    op.add_column("org_users", sa.Column("last_login_at", sa.DateTime(), nullable=True))
    op.add_column("org_users", sa.Column("login_count", sa.Integer(), nullable=False, server_default="0"))

    op.create_table(
        "login_history",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("device_id", sa.String(length=32), nullable=False),
        sa.Column("activity", sa.String(length=8), nullable=False),
        sa.Column("source", sa.String(length=8), nullable=False),
        sa.Column("ip", sa.String(length=45), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_login_history_user_ts", "login_history", ["user_id", "ts"])
    op.create_index("ix_login_history_device_ts", "login_history", ["device_id", "ts"])

    op.create_table(
        "user_devices",
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("device_id", sa.String(length=32), nullable=False),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("logon_count", sa.Integer(), nullable=False),
        sa.Column("is_primary", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("user_id", "device_id"),
    )
    op.create_index("ix_user_devices_device", "user_devices", ["device_id"])

    op.execute("""
        CREATE VIEW employee_connections AS
        SELECT a.user_id AS user_id, b.user_id AS other_user_id, 'shared_device' AS kind,
               a.device_id AS device_id, a.logon_count AS my_logons, b.logon_count AS their_logons
        FROM user_devices a JOIN user_devices b ON a.device_id = b.device_id AND a.user_id <> b.user_id
        UNION ALL
        SELECT user_id, supervisor_id, 'supervisor', CAST(NULL AS VARCHAR(32)), CAST(NULL AS INTEGER), CAST(NULL AS INTEGER)
        FROM org_users WHERE supervisor_id IS NOT NULL
        UNION ALL
        SELECT supervisor_id, user_id, 'direct_report', CAST(NULL AS VARCHAR(32)), CAST(NULL AS INTEGER), CAST(NULL AS INTEGER)
        FROM org_users WHERE supervisor_id IS NOT NULL
    """)


def downgrade() -> None:
    op.execute("DROP VIEW IF EXISTS employee_connections")
    op.drop_index("ix_user_devices_device", table_name="user_devices")
    op.drop_table("user_devices")
    op.drop_index("ix_login_history_device_ts", table_name="login_history")
    op.drop_index("ix_login_history_user_ts", table_name="login_history")
    op.drop_table("login_history")
    with op.batch_alter_table("org_users") as batch:
        batch.drop_column("login_count")
        batch.drop_column("last_login_at")
        batch.drop_column("first_login_at")
