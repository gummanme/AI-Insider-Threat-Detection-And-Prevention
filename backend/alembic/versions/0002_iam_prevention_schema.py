"""IAM and automated prevention layer: identities, sessions-adjacent state, alerts, actions, audit.

Revision ID: 0002_iam_prevention_schema
Revises: 0001_initial_auth_schema

Notes
-----
* The table definitions are written out explicitly (not imported from the models) so this
  migration stays valid when the models evolve.
* On PostgreSQL a trigger makes `audit_log` append-only: UPDATE and DELETE are rejected.
  (The hash chain still detects tampering by anyone who bypasses the trigger, e.g. a superuser.)
"""

from alembic import op
import sqlalchemy as sa


revision = "0002_iam_prevention_schema"
down_revision = "0001_initial_auth_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "org_users",
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("job_role", sa.String(length=64), nullable=False),
        sa.Column("business_unit", sa.String(length=8), nullable=False),
        sa.Column("functional_unit", sa.String(length=64), nullable=False),
        sa.Column("department", sa.String(length=64), nullable=False),
        sa.Column("team", sa.String(length=64), nullable=False),
        sa.Column("supervisor", sa.String(length=128), nullable=False),
        sa.Column("supervisor_id", sa.String(length=16), nullable=True),
        sa.Column("employment_status", sa.String(length=16), nullable=False),
        sa.Column("termination_date", sa.DateTime(), nullable=True),
        sa.Column("account_state", sa.String(length=24), nullable=False),
        sa.Column("is_privileged", sa.Boolean(), nullable=False),
        sa.Column("password_hash", sa.String(length=128), nullable=False),
        sa.Column("totp_secret", sa.String(length=64), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint('user_id'),
    )
    op.create_index("ix_org_users_account_state", "org_users", ['account_state'], unique=False)
    op.create_index("ix_org_users_email", "org_users", ['email'], unique=False)
    op.create_table(
        "org_user_roles",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("role", sa.String(length=64), nullable=False),
        sa.Column("jit", sa.Boolean(), nullable=False),
        sa.Column("granted_by", sa.String(length=64), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("granted_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("revoked", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['org_users.user_id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index("ix_org_user_roles_user_id", "org_user_roles", ['user_id'], unique=False)
    op.create_table(
        "devices",
        sa.Column("device_id", sa.String(length=32), nullable=False),
        sa.Column("owner_user_id", sa.String(length=16), nullable=True),
        sa.Column("trust", sa.String(length=16), nullable=False),
        sa.Column("blocked", sa.Boolean(), nullable=False),
        sa.Column("login_hold", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('device_id'),
    )
    op.create_index("ix_devices_owner_user_id", "devices", ['owner_user_id'], unique=False)
    op.create_table(
        "user_baselines",
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("work_start_hour", sa.Integer(), nullable=False),
        sa.Column("work_end_hour", sa.Integer(), nullable=False),
        sa.Column("workdays", sa.JSON(), nullable=False),
        sa.Column("known_devices", sa.JSON(), nullable=False),
        sa.Column("home_city", sa.String(length=64), nullable=False),
        sa.Column("home_country", sa.String(length=8), nullable=False),
        sa.Column("home_lat", sa.Float(), nullable=False),
        sa.Column("home_lon", sa.Float(), nullable=False),
        sa.Column("known_countries", sa.JSON(), nullable=False),
        sa.Column("logon_samples", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint('user_id'),
    )
    op.create_table(
        "access_events",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("kind", sa.String(length=12), nullable=False),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("activity", sa.String(length=128), nullable=False),
        sa.Column("resource", sa.String(length=128), nullable=False),
        sa.Column("ip", sa.String(length=45), nullable=False),
        sa.Column("city", sa.String(length=64), nullable=False),
        sa.Column("country", sa.String(length=8), nullable=False),
        sa.Column("lat", sa.Float(), nullable=True),
        sa.Column("lon", sa.Float(), nullable=True),
        sa.Column("device_id", sa.String(length=32), nullable=False),
        sa.Column("decision", sa.String(length=12), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("flagged", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("risk_at_decision", sa.Float(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("resolved_by", sa.String(length=64), nullable=True),
        sa.Column("resolved_at", sa.DateTime(), nullable=True),
        sa.Column("session_id", sa.String(length=64), nullable=True),
        sa.Column("claim_hash", sa.String(length=64), nullable=True),
        sa.Column("claimed", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index("ix_access_events_status", "access_events", ['status'], unique=False)
    op.create_index("ix_access_events_ts", "access_events", ['ts'], unique=False)
    op.create_index("ix_access_events_user_id", "access_events", ['user_id'], unique=False)
    op.create_table(
        "soc_alerts",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("ext_id", sa.String(length=64), nullable=True),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("threat_type", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=10), nullable=False),
        sa.Column("risk_score", sa.Float(), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("source_ip", sa.String(length=45), nullable=False),
        sa.Column("device", sa.String(length=32), nullable=False),
        sa.Column("location", sa.String(length=64), nullable=False),
        sa.Column("indicators", sa.JSON(), nullable=False),
        sa.Column("model", sa.String(length=128), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("user_risk_after", sa.Float(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint("ext_id", name="uq_soc_alerts_ext_id"),
    )
    op.create_index("ix_soc_alerts_severity", "soc_alerts", ['severity'], unique=False)
    op.create_index("ix_soc_alerts_status", "soc_alerts", ['status'], unique=False)
    op.create_index("ix_soc_alerts_ts", "soc_alerts", ['ts'], unique=False)
    op.create_index("ix_soc_alerts_user_id", "soc_alerts", ['user_id'], unique=False)
    op.create_table(
        "enforcement_actions",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("action_type", sa.String(length=32), nullable=False),
        sa.Column("params", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=12), nullable=False),
        sa.Column("automatic", sa.Boolean(), nullable=False),
        sa.Column("rule", sa.String(length=128), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("requested_by", sa.String(length=64), nullable=False),
        sa.Column("requires_approvals", sa.Integer(), nullable=False),
        sa.Column("required_role", sa.String(length=16), nullable=False),
        sa.Column("previous_state", sa.JSON(), nullable=False),
        sa.Column("result", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.Column("executed_at", sa.DateTime(), nullable=True),
        sa.Column("undone_at", sa.DateTime(), nullable=True),
        sa.Column("undone_by", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(['alert_id'], ['soc_alerts.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index("ix_enforcement_actions_action_type", "enforcement_actions", ['action_type'], unique=False)
    op.create_index("ix_enforcement_actions_alert_id", "enforcement_actions", ['alert_id'], unique=False)
    op.create_index("ix_enforcement_actions_created_at", "enforcement_actions", ['created_at'], unique=False)
    op.create_index("ix_enforcement_actions_status", "enforcement_actions", ['status'], unique=False)
    op.create_index("ix_enforcement_actions_user_id", "enforcement_actions", ['user_id'], unique=False)
    op.create_table(
        "action_approvals",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("action_id", sa.Integer(), nullable=False),
        sa.Column("approver", sa.String(length=64), nullable=False),
        sa.Column("approver_role", sa.String(length=16), nullable=False),
        sa.Column("decision", sa.String(length=10), nullable=False),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.ForeignKeyConstraint(['action_id'], ['enforcement_actions.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index("ix_action_approvals_action_id", "action_approvals", ['action_id'], unique=False)
    op.create_table(
        "user_restrictions",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("value", sa.JSON(), nullable=False),
        sa.Column("action_id", sa.Integer(), nullable=True),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("expires_at", sa.DateTime(), nullable=True),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index("ix_user_restrictions_action_id", "user_restrictions", ['action_id'], unique=False)
    op.create_index("ix_user_restrictions_user_active", "user_restrictions", ['user_id', 'active'], unique=False)
    op.create_index("ix_user_restrictions_user_id", "user_restrictions", ['user_id'], unique=False)
    op.create_table(
        "authz_decisions",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("resource", sa.String(length=128), nullable=False),
        sa.Column("decision", sa.String(length=12), nullable=False),
        sa.Column("reason", sa.String(length=255), nullable=False),
        sa.Column("rule", sa.String(length=128), nullable=False),
        sa.Column("risk", sa.Float(), nullable=False),
        sa.Column("context", sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index("ix_authz_decisions_ts", "authz_decisions", ['ts'], unique=False)
    op.create_index("ix_authz_decisions_user_id", "authz_decisions", ['user_id'], unique=False)
    op.create_table(
        "fp_feedback",
        sa.Column("id", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("alert_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.String(length=16), nullable=False),
        sa.Column("threat_type", sa.String(length=128), nullable=False),
        sa.Column("label", sa.String(length=24), nullable=False),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.Column("analyst", sa.String(length=64), nullable=False),
        sa.Column("note", sa.String(length=None), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index("ix_fp_feedback_alert_id", "fp_feedback", ['alert_id'], unique=False)
    op.create_table(
        "audit_log",
        sa.Column("seq", sa.Integer(), nullable=False, autoincrement=True),
        sa.Column("ts", sa.DateTime(), nullable=False),
        sa.Column("actor", sa.String(length=64), nullable=False),
        sa.Column("actor_type", sa.String(length=12), nullable=False),
        sa.Column("event_type", sa.String(length=48), nullable=False),
        sa.Column("subject", sa.String(length=64), nullable=False),
        sa.Column("detail", sa.JSON(), nullable=False),
        sa.Column("automatic", sa.Boolean(), nullable=False),
        sa.Column("alert_id", sa.Integer(), nullable=True),
        sa.Column("rule", sa.String(length=128), nullable=False),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("hash", sa.String(length=64), nullable=False),
        sa.PrimaryKeyConstraint('seq'),
        sa.UniqueConstraint("hash", name="uq_audit_log_hash"),
    )
    op.create_index("ix_audit_log_event_type", "audit_log", ['event_type'], unique=False)
    op.create_index("ix_audit_log_ts", "audit_log", ['ts'], unique=False)
    op.create_table(
        "soc_operators",
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("display_name", sa.String(length=128), nullable=False),
        sa.Column("password_hash", sa.String(length=128), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("org_user_id", sa.String(length=16), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('username'),
    )

    if op.get_bind().dialect.name == "postgresql":
        op.execute("""
            CREATE OR REPLACE FUNCTION audit_log_immutable() RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'audit_log is append-only';
            END;
            $$ LANGUAGE plpgsql;
        """)
        op.execute("""
            CREATE TRIGGER audit_log_no_update_delete
            BEFORE UPDATE OR DELETE ON audit_log
            FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
        """)
        op.execute("""
            CREATE TRIGGER audit_log_no_truncate
            BEFORE TRUNCATE ON audit_log
            FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();
        """)


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log")
        op.execute("DROP TRIGGER IF EXISTS audit_log_no_update_delete ON audit_log")
        op.execute("DROP FUNCTION IF EXISTS audit_log_immutable()")
    op.drop_table("soc_operators")
    op.drop_table("audit_log")
    op.drop_table("fp_feedback")
    op.drop_table("authz_decisions")
    op.drop_table("user_restrictions")
    op.drop_table("action_approvals")
    op.drop_table("enforcement_actions")
    op.drop_table("soc_alerts")
    op.drop_table("access_events")
    op.drop_table("user_baselines")
    op.drop_table("devices")
    op.drop_table("org_user_roles")
    op.drop_table("org_users")
