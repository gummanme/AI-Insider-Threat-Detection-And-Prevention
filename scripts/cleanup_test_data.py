"""Targeted removal of test-generated demo records (NOT a reset). Dry run by default.

    python scripts/cleanup_test_data.py --local                      # dry run: report only, changes nothing
    python scripts/cleanup_test_data.py --local --apply --yes         # apply exactly the reported scope

What counts as test-generated (everything else is kept):
  * soc_alerts whose model is soc_latency, soc_e2e or audit_probe (written by eval/soc_latency.py, eval/soc_e2e.py
    and the 2026-11-20 audit probe), plus the single portal DLP alert for IEB0153 created by the 2026-11-20 audit
    browser test (ids given explicitly below, so a later real portal alert is never matched);
  * the enforcement_actions of those alerts, their action_approvals (cascade) and user_restrictions;
  * the two legacy `audit.probe.*@example.com` accounts (and their refresh tokens, cascade).

Always kept: audit_log (append-only, hash-chained; entries keep their alert_id even after the alert row is gone),
access_events and authz_decisions (sign-in and authorization history, incl. the audits' failed-login evidence),
fp_feedback, login_history, identities, baselines, devices, SOC operators, the 2026-10-29 replay alerts.
Risk: for employees whose only alerts are test alerts, the rolling risk (Redis `risk:<id>`) and
org_users.risk_score are reset to 0; employees who also have kept alerts keep their risk.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import date, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import create_async_engine  # noqa: E402

from backend.app.config import settings  # noqa: E402

TEST_MODELS = ("soc_latency", "soc_e2e", "audit_probe")
AUDIT_PORTAL_ALERT = {"user_id": "IEB0153", "model": "Employee workspace DLP rules", "date": date(2026, 11, 20)}
PROBE_EMAIL_PATTERN = "audit.probe.%@example.com"


def _j(v):
    return v.isoformat() if isinstance(v, (datetime, date)) else str(v)


async def inventory(conn) -> dict:
    q = lambda sql, **p: conn.execute(text(sql), p)  # noqa: E731
    alerts = (await q(
        "SELECT id, ext_id, user_id, threat_type, severity, risk_score, model, status, ts, created_at FROM soc_alerts "
        "WHERE model = ANY(:m) OR (user_id = :u AND model = :pm AND created_at::date = :d) ORDER BY id",
        m=list(TEST_MODELS), u=AUDIT_PORTAL_ALERT["user_id"], pm=AUDIT_PORTAL_ALERT["model"],
        d=AUDIT_PORTAL_ALERT["date"])).mappings().all()
    ids = [a["id"] for a in alerts]
    actions = (await q(
        "SELECT id, alert_id, user_id, action_type, params, status, automatic, created_at, executed_at, undone_at "
        "FROM enforcement_actions WHERE alert_id = ANY(:i) ORDER BY id", i=ids)).mappings().all()
    act_ids = [a["id"] for a in actions]
    approvals = (await q("SELECT id, action_id, approver, decision, ts FROM action_approvals WHERE action_id = ANY(:i) "
                         "ORDER BY id", i=act_ids)).mappings().all()
    restrictions = (await q("SELECT id, user_id, kind, value, action_id, active, created_at FROM user_restrictions "
                            "WHERE action_id = ANY(:i) ORDER BY id", i=act_ids)).mappings().all()
    fp = (await q("SELECT id, alert_id FROM fp_feedback WHERE alert_id = ANY(:i)", i=ids)).mappings().all()
    test_users = sorted({a["user_id"] for a in alerts})
    users_with_kept_alerts = sorted(set((await q(
        "SELECT DISTINCT user_id FROM soc_alerts WHERE user_id = ANY(:u) AND NOT (id = ANY(:i))",
        u=test_users, i=ids)).scalars().all()))
    risk_reset = [u for u in test_users if u not in users_with_kept_alerts]
    states = (await q("SELECT user_id, account_state, risk_score FROM org_users WHERE user_id = ANY(:u) ORDER BY 1",
                      u=test_users)).mappings().all()
    legacy = (await q("SELECT u.id, u.email, r.name AS role, u.is_active, "
                      "(SELECT count(*) FROM refresh_tokens t WHERE t.user_id = u.id) AS refresh_tokens "
                      "FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.email LIKE :p ORDER BY u.email",
                      p=PROBE_EMAIL_PATTERN)).mappings().all()
    kept = (await q("SELECT model, count(*) AS n, min(created_at) AS first, max(created_at) AS last FROM soc_alerts "
                    "WHERE NOT (id = ANY(:i)) GROUP BY model ORDER BY 3", i=ids)).mappings().all()
    audit = (await q("SELECT count(*) AS n, min(seq) AS first_seq, max(seq) AS last_seq FROM audit_log")).mappings().one()
    audit_refs = (await q("SELECT count(*) FROM audit_log WHERE alert_id = ANY(:i)", i=ids)).scalar()
    keep_counts = {t: (await q(f"SELECT count(*) FROM {t}")).scalar()
                   for t in ("access_events", "authz_decisions", "fp_feedback", "login_history")}
    return {
        "delete": {"soc_alerts": [dict(a) for a in alerts], "enforcement_actions": [dict(a) for a in actions],
                   "action_approvals": [dict(a) for a in approvals], "user_restrictions": [dict(r) for r in restrictions],
                   "fp_feedback": [dict(f) for f in fp], "legacy_users": [dict(u) for u in legacy]},
        "risk_reset_users": risk_reset, "test_users_with_kept_alerts": users_with_kept_alerts,
        "test_user_states": [dict(s) for s in states],
        "keep": {"soc_alerts_by_model": [dict(k) for k in kept], "audit_log": dict(audit),
                 "audit_entries_referencing_deleted_alerts": audit_refs, **keep_counts},
    }


async def apply(conn, inv: dict) -> dict:
    ids = [a["id"] for a in inv["delete"]["soc_alerts"]]
    act_ids = [a["id"] for a in inv["delete"]["enforcement_actions"]]
    q = lambda sql, **p: conn.execute(text(sql), p)  # noqa: E731
    done = {}
    done["user_restrictions"] = (await q("DELETE FROM user_restrictions WHERE action_id = ANY(:i)", i=act_ids)).rowcount
    done["action_approvals"] = (await q("DELETE FROM action_approvals WHERE action_id = ANY(:i)", i=act_ids)).rowcount
    done["enforcement_actions"] = (await q("DELETE FROM enforcement_actions WHERE id = ANY(:i)", i=act_ids)).rowcount
    done["fp_feedback"] = (await q("DELETE FROM fp_feedback WHERE alert_id = ANY(:i)", i=ids)).rowcount
    done["soc_alerts"] = (await q("DELETE FROM soc_alerts WHERE id = ANY(:i)", i=ids)).rowcount
    done["legacy_users"] = (await q("DELETE FROM users WHERE id = ANY(:i)",
                                    i=[u["id"] for u in inv["delete"]["legacy_users"]])).rowcount
    done["org_users_risk_reset"] = (await q("UPDATE org_users SET risk_score = 0 WHERE user_id = ANY(:u)",
                                            u=inv["risk_reset_users"])).rowcount
    # Record the clean-up itself in the hash-chained audit log (the log is never edited, only appended to).
    from sqlalchemy.ext.asyncio import AsyncSession
    from backend.app.application.iam.audit import AuditService
    async with AsyncSession(bind=conn, expire_on_commit=False) as s:
        await AuditService().append(
            s, event_type="admin.test_data_cleanup", actor="scripts/cleanup_test_data.py", actor_type="admin",
            automatic=False, rule="manual:test_data_cleanup",
            detail={"deleted_alert_ids": ids, "deleted_counts": dict(done),
                    "risk_reset_users": inv["risk_reset_users"],
                    "legacy_accounts_deleted": [u["email"] for u in inv["delete"]["legacy_users"]]})
        await s.flush()
    expected = {k: len(inv["delete"][k]) for k in ("user_restrictions", "enforcement_actions", "soc_alerts",
                                                   "legacy_users", "fp_feedback")}
    for k, n in expected.items():
        if done[k] != n:
            raise RuntimeError(f"{k}: expected {n} rows, got {done[k]}; rolled back")
    return done


async def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--local", action="store_true")
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--yes", action="store_true")
    ap.add_argument("--report", default="results/audit_2026-11-20/cleanup_dry_run.json")
    a = ap.parse_args()
    if a.apply and not a.yes:
        sys.exit("--apply needs --yes")
    url = settings.DATABASE_URL.replace("@postgres:", "@localhost:") if a.local else settings.DATABASE_URL
    engine = create_async_engine(url)
    async with engine.begin() as conn:
        if not a.apply:
            await conn.execute(text("SET TRANSACTION READ ONLY"))
        inv = await inventory(conn)
        if a.apply:
            inv["applied"] = await apply(conn, inv)
    await engine.dispose()

    if a.apply and inv["risk_reset_users"] and not settings.IAM_FAKE_REDIS:
        import redis.asyncio as aioredis
        url_r = settings.REDIS_URL.replace("redis://redis:", "redis://localhost:") if a.local else settings.REDIS_URL
        r = aioredis.from_url(url_r)
        inv["applied"]["redis_risk_keys_deleted"] = await r.delete(*[f"risk:{u}" for u in inv["risk_reset_users"]])
        await r.aclose()

    Path(a.report).parent.mkdir(parents=True, exist_ok=True)
    Path(a.report).write_text(json.dumps(inv, indent=2, default=_j), encoding="utf-8")
    d = inv["delete"]
    print(("APPLIED" if a.apply else "DRY RUN (nothing changed)") + f" -> {a.report}")
    for k in d:
        print(f"  delete {k}: {len(d[k])}")
    print(f"  reset risk for {len(inv['risk_reset_users'])} employee(s); keep risk for {inv['test_users_with_kept_alerts']}")
    print(f"  keep audit_log: {inv['keep']['audit_log']}")


if __name__ == "__main__":
    asyncio.run(main())
