"""Seeds the identity store from the CERT dataset (LDAP + logon history) and creates SOC operators."""
from __future__ import annotations

import csv
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable

import structlog
from sqlalchemy import delete, func, insert, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.application.iam.iam_auth import derive_totp_secret, hash_password
from backend.app.domain.iam.enums import AccountState
from backend.app.infrastructure.iam import geo
from backend.app.infrastructure.iam.db_models import (
    Device, LoginHistory, OrgUser, SocOperator, UserBaseline, UserDevice,
)

logger = structlog.get_logger("app.iam.seed")

_PREFIX = re.compile(r"^\s*\d+\s*-\s*")
_FIXES = {"Adminstration": "Administration"}   # typo present in the CERT LDAP files


def clean_unit(value: str) -> str:
    v = _PREFIX.sub("", value or "").strip()
    return _FIXES.get(v, v)


@dataclass
class LdapRecord:
    user_id: str
    name: str
    email: str
    job_role: str
    business_unit: str
    functional_unit: str
    department: str
    team: str
    supervisor: str
    first_month: str
    last_month: str


def parse_ldap(ldap_dir: Path) -> tuple[dict[str, LdapRecord], list[str]]:
    """Reads every monthly LDAP snapshot. The latest row per user wins (captures promotions);
    first/last month give the employment window."""
    files = sorted(ldap_dir.glob("*.csv"))
    if not files:
        raise FileNotFoundError(f"No LDAP csv files in {ldap_dir}")
    users: dict[str, LdapRecord] = {}
    months = [f.stem for f in files]
    for f in files:
        with f.open(newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.DictReader(fh):
                uid = (row.get("user_id") or "").strip()
                if not uid:
                    continue
                prev = users.get(uid)
                users[uid] = LdapRecord(
                    user_id=uid, name=row.get("employee_name", "").strip(), email=row.get("email", "").strip(),
                    job_role=row.get("role", "").strip(), business_unit=row.get("business_unit", "").strip(),
                    functional_unit=clean_unit(row.get("functional_unit", "")),
                    department=clean_unit(row.get("department", "")), team=clean_unit(row.get("team", "")),
                    supervisor=row.get("supervisor", "").strip(),
                    first_month=prev.first_month if prev else f.stem, last_month=f.stem)
    return users, months


def _next_month_start(month: str) -> datetime:
    y, m = (int(x) for x in month.split("-"))
    return datetime(y + (m == 12), 1 if m == 12 else m + 1, 1)


@dataclass
class LogonProfile:
    hours: list[int] = field(default_factory=list)
    weekdays: Counter = field(default_factory=Counter)
    pcs: Counter = field(default_factory=Counter)


def load_insider_windows(answers_dir: Path | None, release: str = "4.2") -> dict[str, tuple[datetime, datetime]]:
    """Malicious-activity windows from the CERT answers file (insiders.csv), so the learned
    'normal' baseline is not polluted by the very behaviour we want to detect."""
    windows: dict[str, tuple[datetime, datetime]] = {}
    path = (answers_dir / "insiders.csv") if answers_dir else None
    if path is None or not path.exists():
        return windows
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row["dataset"] != release:
                continue
            try:
                windows[row["user"]] = (datetime.strptime(row["start"], "%m/%d/%Y %H:%M:%S"),
                                        datetime.strptime(row["end"], "%m/%d/%Y %H:%M:%S"))
            except ValueError:
                continue
    return windows


def read_logon_profiles(logon_csv: Path, wanted: set[str],
                        exclude: dict[str, tuple[datetime, datetime]] | None = None,
                        ) -> tuple[dict[str, LogonProfile], dict[str, Counter]]:
    """Streams logon.csv once. Returns per-user profiles and per-PC user counts."""
    exclude = exclude or {}
    profiles: dict[str, LogonProfile] = defaultdict(LogonProfile)
    pc_users: dict[str, Counter] = defaultdict(Counter)
    wd_cache: dict[str, int] = {}
    with logon_csv.open(newline="", encoding="utf-8", errors="replace") as fh:
        reader = csv.reader(fh)
        next(reader, None)
        for row in reader:
            if len(row) < 5 or row[2] not in wanted or row[4] not in ("Logon", "Logoff"):
                continue
            stamp = row[1]                       # MM/DD/YYYY HH:MM:SS
            window = exclude.get(row[2])
            if window is not None and window[0].date() <= datetime.strptime(stamp, "%m/%d/%Y %H:%M:%S").date() <= window[1].date():
                continue
            p = profiles[row[2]]
            p.hours.append(int(stamp[11:13]))    # logons AND logoffs: together they span the working day
            if row[4] == "Logon":
                day = stamp[:10]
                wd = wd_cache.get(day)
                if wd is None:
                    wd = wd_cache[day] = date(int(day[6:10]), int(day[0:2]), int(day[3:5])).weekday()
                p.weekdays[wd] += 1
                p.pcs[row[3]] += 1
                pc_users[row[3]][row[2]] += 1
    return profiles, pc_users


def baseline_from_profile(p: LogonProfile | None) -> dict[str, Any]:
    """Normal working window = 5th..95th percentile of logon/logoff hours, padded."""
    if p is None or len(p.hours) < 20 or not p.weekdays:
        return {"work_start_hour": 7, "work_end_hour": 19, "workdays": [0, 1, 2, 3, 4], "known_devices": [], "samples": 0}
    hours = sorted(p.hours)
    lo = hours[int(len(hours) * 0.05)]
    hi = hours[min(len(hours) - 1, int(len(hours) * 0.95))]
    total = sum(p.weekdays.values())
    workdays = sorted(d for d, n in p.weekdays.items() if n / total >= 0.05) or [0, 1, 2, 3, 4]
    known = [pc for pc, n in p.pcs.most_common() if n >= 3] or [pc for pc, _ in p.pcs.most_common(1)]
    return {"work_start_hour": max(0, lo - 1), "work_end_hour": min(24, hi + 2), "workdays": workdays,
            "known_devices": known[:8], "samples": len(p.hours)}


async def seed_org(
    session_factory: async_sessionmaker[AsyncSession], *, cert_root: Path, org_password: str, secret_key: str,
    privileged_roles: Iterable[str], limit_users: int | None = None, reset: bool = False,
    answers_dir: Path | None = None, apply_terminations: bool = False,
) -> dict[str, int]:
    ldap_dir, logon_csv = cert_root / "LDAP", cert_root / "logon.csv"
    users, months = parse_ldap(ldap_dir)
    last_month = months[-1]
    uids = sorted(users)[:limit_users] if limit_users else sorted(users)
    wanted = set(uids)
    logger.info("ldap parsed", users=len(users), months=len(months))

    profiles: dict[str, LogonProfile] = {}
    pc_users: dict[str, Counter] = {}
    if logon_csv.exists():
        profiles, pc_users = read_logon_profiles(logon_csv, wanted, load_insider_windows(answers_dir))
        logger.info("logon baselines built", users=len(profiles), pcs=len(pc_users))
    else:
        logger.warning("logon.csv not found; using default baselines", path=str(logon_csv))

    by_name = {u.name: u.user_id for u in users.values()}
    pw_hash = hash_password(org_password)           # one demo hash shared by all seeded users
    priv = set(privileged_roles)

    async with session_factory() as session:
        if reset:
            for model in (Device, UserBaseline, OrgUser):
                await session.execute(delete(model))
        existing = set((await session.execute(select(OrgUser.user_id))).scalars().all())
        created = 0
        for uid in uids:
            if uid in existing:
                continue
            u = users[uid]
            office = geo.office_for_unit(u.functional_unit)
            terminated = u.last_month < last_month
            base = baseline_from_profile(profiles.get(uid))
            session.add(OrgUser(
                user_id=uid, name=u.name, email=u.email, job_role=u.job_role, business_unit=u.business_unit,
                functional_unit=u.functional_unit, department=u.department, team=u.team, supervisor=u.supervisor,
                supervisor_id=by_name.get(u.supervisor), employment_status="terminated" if terminated else "active",
                termination_date=_next_month_start(u.last_month) if terminated else None,
                # CERT insiders leave after their incident. Their history is replayed, so accounts stay
                # active unless apply_terminations is set; employment_status/termination_date are recorded.
                account_state=AccountState.TERMINATED.value if (terminated and apply_terminations) else AccountState.ACTIVE.value,
                is_privileged=u.job_role in priv, password_hash=pw_hash,
                totp_secret=derive_totp_secret(secret_key, uid)))
            session.add(UserBaseline(
                user_id=uid, work_start_hour=base["work_start_hour"], work_end_hour=base["work_end_hour"],
                workdays=base["workdays"], known_devices=base["known_devices"], home_city=office.city,
                home_country=office.country, home_lat=office.lat, home_lon=office.lon,
                known_countries=[office.country], logon_samples=base["samples"]))
            created += 1
        await session.flush()

        existing_pcs = set((await session.execute(select(Device.device_id))).scalars().all())
        pcs = 0
        for pc, counter in pc_users.items():
            if pc in existing_pcs:
                continue
            session.add(Device(device_id=pc, owner_user_id=counter.most_common(1)[0][0], trust="trusted"))
            pcs += 1
        await session.commit()
    return {"users": created, "devices": pcs, "terminated": sum(1 for u in users.values() if u.last_month < last_month)}


SOC_OPERATORS = [
    ("analyst1", "SOC Analyst One", "soc_analyst"),
    ("analyst.jonna", "Jonna (SOC Analyst)", "soc_analyst"),
    ("lead1", "SOC Lead One", "soc_lead"),
    ("admin1", "Platform Admin", "admin"),
]


async def seed_soc_operators(session_factory: async_sessionmaker[AsyncSession], password: str) -> int:
    """Dashboard users. Each is linked to a real ITAdmin employee identity so the
    'analysts cannot act on their own account' rule has something to bite on."""
    async with session_factory() as session:
        existing = {o.username: o for o in (await session.execute(select(SocOperator))).scalars().all()}
        todo = [o for o in SOC_OPERATORS if o[0] not in existing]
        admins = (await session.execute(
            select(OrgUser.user_id).where(OrgUser.job_role == "ITAdmin", OrgUser.employment_status == "active")
            .order_by(OrgUser.user_id).limit(len(SOC_OPERATORS)))).scalars().all()
        # Operators created before the employees were seeded (e.g. at API start-up) get linked now.
        linked = 0
        for i, (username, _, _) in enumerate(SOC_OPERATORS):
            op = existing.get(username)
            if op is not None and op.org_user_id is None and i < len(admins):
                op.org_user_id = admins[i]
                linked += 1
        if not todo:
            await session.commit()
            return linked
        pw = hash_password(password, rounds=12)
        for username, name, role in todo:
            i = [o[0] for o in SOC_OPERATORS].index(username)
            session.add(SocOperator(username=username, display_name=name, password_hash=pw, role=role,
                                    org_user_id=admins[i] if i < len(admins) else None))
        await session.commit()
        return len(todo)


# ---------------------------------------------------------------------------- login history
def _parse_ts(stamp: str) -> datetime:
    """CERT timestamp 'MM/DD/YYYY HH:MM:SS' -> datetime (fast path, no strptime)."""
    return datetime(int(stamp[6:10]), int(stamp[0:2]), int(stamp[3:5]), int(stamp[11:13]), int(stamp[14:16]), int(stamp[17:19]))


@dataclass
class _Agg:
    first: datetime | None = None
    last: datetime | None = None
    count: int = 0

    def add(self, ts: datetime) -> None:
        self.count += 1
        if self.first is None or ts < self.first:
            self.first = ts
        if self.last is None or ts > self.last:
            self.last = ts


async def seed_login_history(
    session_factory: async_sessionmaker[AsyncSession], *, logon_csv: Path, users: set[str] | None = None,
    replace: bool = False, chunk: int = 20_000,
) -> dict[str, int]:
    """Loads logon.csv into login_history (employee id, timestamp, device id, Logon/Logoff) and derives
    user_devices plus each employee's first/last login and login count.

    Idempotent: if CERT history is already loaded it does nothing unless `replace` is set."""
    async with session_factory() as session:
        loaded = (await session.execute(
            select(func.count()).select_from(LoginHistory).where(LoginHistory.source == "cert"))).scalar_one()
        if loaded and not replace:
            return {"events": 0, "skipped": loaded, "device_links": 0}
        known = set((await session.execute(select(OrgUser.user_id))).scalars().all())
        wanted = known if users is None else (users & known)
        if replace:
            await session.execute(delete(LoginHistory).where(LoginHistory.source == "cert"))
            await session.execute(delete(UserDevice))
        await session.commit()

    per_user: dict[str, _Agg] = defaultdict(_Agg)
    per_dev: dict[tuple[str, str], _Agg] = defaultdict(_Agg)
    buffer: list[tuple[str, datetime, str, str]] = []
    total = 0

    async def flush(session: AsyncSession) -> None:
        nonlocal buffer
        if not buffer:
            return
        if session.bind is not None and session.bind.dialect.name == "postgresql":
            conn = await session.connection()
            raw = await conn.get_raw_connection()
            await raw.driver_connection.copy_records_to_table(
                "login_history", columns=["user_id", "ts", "device_id", "activity", "source", "ip"],
                records=[(u, ts, pc, act, "cert", "") for u, ts, pc, act in buffer])
        else:
            await session.execute(insert(LoginHistory), [
                {"user_id": u, "ts": ts, "device_id": pc, "activity": act, "source": "cert", "ip": ""}
                for u, ts, pc, act in buffer])
        buffer = []

    async with session_factory() as session:
        with logon_csv.open(newline="", encoding="utf-8", errors="replace") as fh:
            reader = csv.reader(fh)
            next(reader, None)
            for row in reader:
                if len(row) < 5 or row[2] not in wanted or row[4] not in ("Logon", "Logoff"):
                    continue
                ts = _parse_ts(row[1])
                buffer.append((row[2], ts, row[3], row[4]))
                if row[4] == "Logon":
                    per_user[row[2]].add(ts)
                    per_dev[(row[2], row[3])].add(ts)
                total += 1
                if len(buffer) >= chunk:
                    await flush(session)
        await flush(session)

        best: dict[str, tuple[str, int]] = {}
        for (uid, pc), agg in per_dev.items():
            if uid not in best or agg.count > best[uid][1]:
                best[uid] = (pc, agg.count)
        await session.execute(insert(UserDevice), [
            {"user_id": uid, "device_id": pc, "first_seen": a.first, "last_seen": a.last, "logon_count": a.count,
             "is_primary": best[uid][0] == pc} for (uid, pc), a in per_dev.items()])
        if per_user:
            await session.execute(update(OrgUser), [
                {"user_id": uid, "first_login_at": a.first, "last_login_at": a.last, "login_count": a.count}
                for uid, a in per_user.items()])
        await session.commit()
    logger.info("login history loaded", events=total, users=len(per_user), device_links=len(per_dev))
    return {"events": total, "skipped": 0, "device_links": len(per_dev)}
