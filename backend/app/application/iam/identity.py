"""Identity directory: per-employee login record, devices and connections, for the SOC console.

Also keeps the login dataset current: every login/logoff made through the IAM service is written to
`login_history` / `user_devices` and rolled up on `org_users`.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import and_, case, func, or_, select

from backend.app.application.iam.serializers import action_dict, alert_dict, event_dict
from backend.app.domain.iam.clock import iso, utcnow
from backend.app.domain.iam.entities import NotFound
from backend.app.infrastructure.iam.db_models import (
    AccessEvent, AuthzDecision, Device, EnforcementAction, LoginHistory, OrgUser, SocAlert, UserBaseline,
    UserDevice, UserRestriction,
)


# ----------------------------------------------------------------------------- writing
async def record_login(session, user: OrgUser, ts: datetime, device_id: str, ip: str = "",
                       activity: str = "Logon") -> None:
    """Append to the company login record. Called for every login/logoff through the IAM service."""
    session.add(LoginHistory(user_id=user.user_id, ts=ts, device_id=device_id or "", activity=activity,
                             source="iam", ip=ip or ""))
    if activity != "Logon":
        return
    user.login_count = (user.login_count or 0) + 1
    if user.first_login_at is None or ts < user.first_login_at:
        user.first_login_at = ts
    if user.last_login_at is None or ts > user.last_login_at:
        user.last_login_at = ts
    if device_id:
        link = await session.get(UserDevice, (user.user_id, device_id))
        if link is None:
            has_any = (await session.execute(
                select(func.count()).select_from(UserDevice).where(UserDevice.user_id == user.user_id))).scalar_one()
            session.add(UserDevice(user_id=user.user_id, device_id=device_id, first_seen=ts, last_seen=ts,
                                   logon_count=1, is_primary=not has_any))
        else:
            link.logon_count += 1
            link.first_seen = min(link.first_seen, ts)
            link.last_seen = max(link.last_seen, ts)


# ----------------------------------------------------------------------------- reading
def _login_dict(r: LoginHistory) -> dict[str, Any]:
    return {"id": r.id, "time": iso(r.ts), "activity": r.activity, "device": r.device_id, "source": r.source, "ip": r.ip}


def _employee_row(u: OrgUser, devices: int, risk: float) -> dict[str, Any]:
    return {
        "id": u.user_id, "name": u.name, "email": u.email, "role": u.job_role, "unit": u.functional_unit,
        "department": u.department, "team": u.team, "state": u.account_state, "privileged": u.is_privileged,
        "employment": u.employment_status, "risk": round(risk, 1), "first_login": iso(u.first_login_at),
        "last_login": iso(u.last_login_at), "logins": u.login_count or 0, "devices": devices,
    }


async def summary(session) -> dict[str, Any]:
    employees = (await session.execute(select(func.count()).select_from(OrgUser))).scalar_one()
    events = (await session.execute(select(func.count()).select_from(LoginHistory))).scalar_one()
    links = (await session.execute(select(func.count()).select_from(UserDevice))).scalar_one()
    shared = (await session.execute(select(func.count()).select_from(
        select(UserDevice.device_id).group_by(UserDevice.device_id).having(func.count() > 1).subquery()))).scalar_one()
    devices = (await session.execute(select(func.count()).select_from(Device))).scalar_one()
    units = (await session.execute(select(OrgUser.functional_unit).distinct().order_by(OrgUser.functional_unit))).scalars().all()
    states = (await session.execute(select(OrgUser.account_state, func.count()).group_by(OrgUser.account_state))).all()
    lo, hi = (await session.execute(select(func.min(LoginHistory.ts), func.max(LoginHistory.ts)))).one()
    return {"employees": employees, "login_events": events, "employee_device_links": links, "devices": devices,
            "shared_devices": shared, "units": [u for u in units if u], "states": {s: n for s, n in states},
            "history_from": iso(lo), "history_to": iso(hi)}


async def list_employees(session, rt, *, q: str = "", unit: str = "", state: str = "", sort: str = "name",
                         limit: int = 50, offset: int = 0) -> dict[str, Any]:
    dev = select(UserDevice.user_id.label("uid"), func.count().label("n")).group_by(UserDevice.user_id).subquery()
    stmt = select(OrgUser, func.coalesce(dev.c.n, 0)).outerjoin(dev, dev.c.uid == OrgUser.user_id)
    cond = []
    if q:
        like = f"%{q}%"
        cond.append(or_(OrgUser.user_id.ilike(like), OrgUser.name.ilike(like), OrgUser.job_role.ilike(like)))
    if unit:
        cond.append(OrgUser.functional_unit == unit)
    if state:
        cond.append(OrgUser.account_state == state)
    if cond:
        stmt = stmt.where(and_(*cond))
    total = (await session.execute(select(func.count()).select_from(OrgUser).where(and_(*cond)) if cond
                                   else select(func.count()).select_from(OrgUser))).scalar_one()
    order = {
        "name": [OrgUser.name], "id": [OrgUser.user_id], "last_login": [OrgUser.last_login_at.desc(), OrgUser.user_id],
        "logins": [OrgUser.login_count.desc(), OrgUser.user_id], "risk": [OrgUser.risk_score.desc(), OrgUser.user_id],
        "devices": [func.coalesce(dev.c.n, 0).desc(), OrgUser.user_id],
    }.get(sort, [OrgUser.name])
    rows = (await session.execute(stmt.order_by(*order).limit(min(limit, 200)).offset(offset))).all()
    items = [_employee_row(u, n, await rt.container.risk.current(u.user_id)) for u, n in rows]
    return {"total": total, "items": items, "offset": offset}


async def login_history(session, user_id: str, limit: int = 25, before_id: int | None = None) -> dict[str, Any]:
    stmt = select(LoginHistory).where(LoginHistory.user_id == user_id)
    if before_id:
        stmt = stmt.where(LoginHistory.id < before_id)
    rows = (await session.execute(stmt.order_by(LoginHistory.ts.desc(), LoginHistory.id.desc()).limit(min(limit, 200)))).scalars().all()
    total = (await session.execute(select(func.count()).select_from(LoginHistory).where(LoginHistory.user_id == user_id))).scalar_one()
    return {"total": total, "items": [_login_dict(r) for r in rows]}


async def employee_profile(session, rt, user_id: str) -> dict[str, Any]:
    c = rt.container
    user = await session.get(OrgUser, user_id)
    if user is None:
        raise NotFound(f"Unknown employee {user_id}")
    now = utcnow()
    base = await session.get(UserBaseline, user_id)

    # ---- connections ---------------------------------------------------------------
    supervisor = None
    if user.supervisor_id:
        sup = await session.get(OrgUser, user.supervisor_id)
        supervisor = {"id": user.supervisor_id, "name": sup.name if sup else user.supervisor,
                      "role": sup.job_role if sup else ""}
    reports = (await session.execute(select(OrgUser).where(OrgUser.supervisor_id == user_id)
                                     .order_by(OrgUser.name).limit(50))).scalars().all()
    teammates = (await session.execute(select(func.count()).select_from(OrgUser).where(
        OrgUser.team == user.team, OrgUser.department == user.department, OrgUser.team != "",
        OrgUser.user_id != user_id))).scalar_one()

    # ---- devices & who else used them ------------------------------------------------
    mine = (await session.execute(select(UserDevice).where(UserDevice.user_id == user_id)
                                  .order_by(UserDevice.logon_count.desc()))).scalars().all()
    ids = [d.device_id for d in mine]
    others: dict[str, list[tuple[UserDevice, str]]] = {}
    if ids:
        rows = (await session.execute(
            select(UserDevice, OrgUser.name).join(OrgUser, OrgUser.user_id == UserDevice.user_id)
            .where(UserDevice.device_id.in_(ids), UserDevice.user_id != user_id)
            .order_by(UserDevice.logon_count.desc()))).all()
        for ud, nm in rows:
            others.setdefault(ud.device_id, []).append((ud, nm))
    flags = {d.device_id: d for d in (await session.execute(select(Device).where(Device.device_id.in_(ids)))).scalars().all()} if ids else {}
    devices, colleagues = [], {}
    for d in mine:
        shared = others.get(d.device_id, [])
        f = flags.get(d.device_id)
        devices.append({
            "id": d.device_id, "logons": d.logon_count, "first_seen": iso(d.first_seen), "last_seen": iso(d.last_seen),
            "primary": d.is_primary, "blocked": bool(f and f.blocked), "login_hold": bool(f and f.login_hold),
            "trust": f.trust if f else "unknown",
            "also_used_by": [{"id": u.user_id, "name": nm, "logons": u.logon_count} for u, nm in shared[:8]],
            "shared_with": len(shared)})
        for u, nm in shared:
            e = colleagues.setdefault(u.user_id, {"id": u.user_id, "name": nm, "devices": [], "logons": 0})
            e["devices"].append(d.device_id)
            e["logons"] += u.logon_count
    shared_colleagues = sorted(colleagues.values(), key=lambda e: (-len(e["devices"]), -e["logons"]))

    # ---- authentication ---------------------------------------------------------------
    sessions = []
    for snap in await c.sessions.snapshot(user_id):
        d = snap["data"]
        sessions.append({"id": snap["sid"][:8], "device": d.get("device", ""), "ip": d.get("ip", ""),
                         "mfa_verified": d.get("mfa") == "1",
                         "created": iso(datetime.fromtimestamp(int(d.get("created", 0)), timezone.utc).replace(tzinfo=None)),
                         "expires_in_s": snap["ttl"]})
    attempts = (await session.execute(select(AccessEvent).where(AccessEvent.user_id == user_id, AccessEvent.kind == "login")
                                      .order_by(AccessEvent.id.desc()).limit(8))).scalars().all()

    # ---- authorisation ----------------------------------------------------------------
    roles = await rt.authz.active_roles(session, user, now)
    policy = c.policies.authz
    grants = [{"action": a, "sensitive": p.sensitive, "category": p.category, "conditions": [x.message or f"{x.attr} {x.op} {x.value}" for x in p.abac]}
              for a, p in policy.permissions.items() if roles.intersection(p.roles)]
    restr = (await session.execute(select(UserRestriction).where(UserRestriction.user_id == user_id, UserRestriction.active.is_(True))
                                   .order_by(UserRestriction.id.desc()))).scalars().all()
    decisions = (await session.execute(select(AuthzDecision).where(AuthzDecision.user_id == user_id)
                                       .order_by(AuthzDecision.id.desc()).limit(10))).scalars().all()
    acts = (await session.execute(select(EnforcementAction).where(EnforcementAction.user_id == user_id)
                                  .order_by(EnforcementAction.id.desc()).limit(10))).scalars().all()
    alerts = (await session.execute(select(SocAlert).where(SocAlert.user_id == user_id)
                                    .order_by(SocAlert.ts.desc()).limit(8))).scalars().all()
    logins = await login_history(session, user_id, limit=15)

    return {
        "identity": {
            "id": user.user_id, "name": user.name, "email": user.email, "role": user.job_role,
            "business_unit": user.business_unit, "unit": user.functional_unit, "department": user.department,
            "team": user.team, "employment": user.employment_status, "left_on": iso(user.termination_date),
            "privileged": user.is_privileged, "teammates": teammates,
        },
        "authentication": {
            "account_state": user.account_state, "mfa_method": "TOTP" if user.totp_secret else "none",
            "first_login": iso(user.first_login_at), "last_login": iso(user.last_login_at), "logins": user.login_count or 0,
            "risk": await c.risk.current(user_id), "sessions": sessions,
            "recent_attempts": [event_dict(e) for e in attempts],
            "baseline": None if base is None else {
                "work_hours": [base.work_start_hour, base.work_end_hour], "workdays": base.workdays,
                "home": f"{base.home_city}, {base.home_country}", "known_devices": base.known_devices},
        },
        "authorisation": {
            "roles": sorted(roles), "permissions": sorted(grants, key=lambda g: g["action"]),
            "restrictions": [{"id": r.id, "kind": r.kind, "value": r.value, "action_id": r.action_id,
                              "expires_at": iso(r.expires_at)} for r in restr],
            "recent_decisions": [{"time": iso(d.ts), "action": d.action, "resource": d.resource,
                                  "decision": d.decision, "reason": d.reason} for d in decisions],
        },
        "devices": devices,
        "connections": {"supervisor": supervisor, "direct_reports": [{"id": r.user_id, "name": r.name, "role": r.job_role} for r in reports],
                        "shared_device_colleagues": shared_colleagues[:30], "shared_device_colleague_count": len(shared_colleagues)},
        "logins": logins,
        "actions": [action_dict(a) for a in acts],
        "alerts": [alert_dict(a) for a in alerts],
    }


async def device_detail(session, device_id: str) -> dict[str, Any]:
    dev = await session.get(Device, device_id)
    rows = (await session.execute(
        select(UserDevice, OrgUser.name, OrgUser.job_role).join(OrgUser, OrgUser.user_id == UserDevice.user_id)
        .where(UserDevice.device_id == device_id).order_by(UserDevice.logon_count.desc()))).all()
    if dev is None and not rows:
        raise NotFound(f"Unknown device {device_id}")
    recent = (await session.execute(select(LoginHistory).where(LoginHistory.device_id == device_id)
                                    .order_by(LoginHistory.ts.desc(), LoginHistory.id.desc()).limit(20))).scalars().all()
    return {
        "id": device_id, "owner": dev.owner_user_id if dev else None, "trust": dev.trust if dev else "unknown",
        "blocked": bool(dev and dev.blocked), "login_hold": bool(dev and dev.login_hold),
        "users": [{"id": u.user_id, "name": nm, "role": role, "logons": u.logon_count, "first_seen": iso(u.first_seen),
                   "last_seen": iso(u.last_seen), "primary": u.is_primary} for u, nm, role in rows],
        "recent": [{**_login_dict(r), "user": r.user_id} for r in recent],
    }
