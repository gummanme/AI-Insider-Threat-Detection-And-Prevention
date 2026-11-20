"""Hash-chained audit log: appends, verification, tamper detection."""
import pytest
from sqlalchemy import delete, text, update

from backend.app.application.iam.audit import GENESIS_HASH, compute_hash, entry_content
from backend.app.infrastructure.iam.db_models import AuditLogEntry
from backend.tests.iam.conftest import SERVICE, alert_payload, soc_token

pytestmark = pytest.mark.asyncio


async def seed_activity(client):
    await client.post("/api/v1/soc/ingest/alert", headers=SERVICE, json=alert_payload("BOB0002", risk=90, threat="Other"))
    await client.post("/api/v1/iam/authz/check", headers=SERVICE, json={"user": "BOB0002", "action": "file.read", "resource": "x"})
    a = await soc_token(client, "analyst1")
    await client.post("/api/v1/soc/actions/force-mfa", headers=a, json={"user_id": "EVE0005"})


async def verify(rt):
    async with rt.container.read() as s:
        return await rt.container.audit.verify_chain(s)


async def test_empty_chain_is_valid(rt):
    r = await verify(rt)
    assert r.ok and r.checked == 0


async def test_chain_links_each_entry_to_the_previous_hash(client, rt):
    await seed_activity(client)
    async with rt.container.read() as s:
        rows = (await s.execute(AuditLogEntry.__table__.select().order_by(AuditLogEntry.seq))).all()
    assert len(rows) >= 5
    assert rows[0].prev_hash == GENESIS_HASH
    for prev, cur in zip(rows, rows[1:]):
        assert cur.prev_hash == prev.hash
    assert len({r.hash for r in rows}) == len(rows)
    assert (await verify(rt)).ok


async def test_hash_is_reproducible_from_row_content(client, rt):
    await seed_activity(client)
    async with rt.container.read() as s:
        row = (await s.execute(AuditLogEntry.__table__.select().order_by(AuditLogEntry.seq).limit(1))).one()
        entity = await s.get(AuditLogEntry, row.seq)
        assert compute_hash(entity.prev_hash, entry_content(entity)) == entity.hash


async def test_editing_a_past_entry_is_detected(client, rt):
    await seed_activity(client)
    async with rt.container.write() as s:
        await s.execute(update(AuditLogEntry).where(AuditLogEntry.seq == 2).values(actor="mallory"))
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 2 and "content" in r.problem


async def test_editing_detail_json_is_detected(client, rt):
    await seed_activity(client)
    async with rt.container.write() as s:
        row = await s.get(AuditLogEntry, 3)
        row.detail = {**row.detail, "decision": "allow", "forged": True}
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 3


async def test_deleting_an_entry_is_detected(client, rt):
    await seed_activity(client)
    async with rt.container.write() as s:
        await s.execute(delete(AuditLogEntry).where(AuditLogEntry.seq == 3))
    r = await verify(rt)
    # detected through the hash link (seq 4 no longer links to its predecessor), not through the numbering
    assert not r.ok and r.first_bad_seq == 4 and "prev_hash" in r.problem and "deleted" in r.problem


async def test_deleting_the_newest_entries_leaves_chain_valid_but_next_append_continues(client, rt):
    await seed_activity(client)
    async with rt.container.read() as s:
        n = (await verify(rt)).checked
    assert n > 0
    # recompute-and-rewrite attack: change a row AND fix its own hash -> the next row no longer links
    async with rt.container.write() as s:
        row = await s.get(AuditLogEntry, 2)
        row.actor = "mallory"
        row.hash = compute_hash(row.prev_hash, entry_content(row))
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 3 and "prev_hash" in r.problem


async def test_swapping_two_entries_is_detected(client, rt):
    await seed_activity(client)
    async with rt.container.write() as s:
        a, b = await s.get(AuditLogEntry, 1), await s.get(AuditLogEntry, 2)
        assert a.event_type != b.event_type
        a.event_type, b.event_type = b.event_type, a.event_type
    assert not (await verify(rt)).ok


async def test_verify_endpoint_reports_ok_then_tampered(client, rt):
    await seed_activity(client)
    lead = await soc_token(client, "lead1")
    ok = (await client.get("/api/v1/soc/audit/verify", headers=lead)).json()
    assert ok["ok"] is True and ok["entries_checked"] > 3
    async with rt.container.write() as s:
        await s.execute(text("UPDATE audit_log SET subject='X' WHERE seq = 1"))
    bad = (await client.get("/api/v1/soc/audit/verify", headers=lead)).json()
    assert bad["ok"] is False and bad["first_bad_seq"] == 1


async def test_entries_record_who_what_why_and_automatic_vs_manual(client):
    await seed_activity(client)
    lead = await soc_token(client, "lead1")
    rows = (await client.get("/api/v1/soc/audit?limit=100", headers=lead)).json()
    by_event = {}
    for r in rows:
        by_event.setdefault(r["event"], []).append(r)
    auto = by_event["enforcement.executed"]
    manual = [r for r in auto if not r["automatic"]]
    assert manual and manual[0]["actor"] == "analyst1" and manual[0]["rule"] == "manual:analyst1"
    system = [r for r in auto if r["automatic"]]
    assert system and system[0]["actor"] == "system" and system[0]["alert_id"] and system[0]["rule"].startswith("tier:")
    assert by_event["authz.decision"][0]["subject"] == "BOB0002"
    assert by_event["alert.ingested"][0]["detail"]["planned"]


async def test_concurrent_writers_do_not_fork_the_chain(client, rt):
    import asyncio
    await asyncio.gather(*[
        client.post("/api/v1/iam/authz/check", headers=SERVICE,
                    json={"user": "BOB0002", "action": "file.read", "resource": f"r{i}"}) for i in range(15)])
    r = await verify(rt)
    assert r.ok and r.checked == 15
