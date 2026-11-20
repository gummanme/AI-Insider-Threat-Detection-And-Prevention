"""Audit verifier: PostgreSQL sequence gaps are reported but are not chain breaks; real tampering is still detected.

A sequence gap is simulated by renumbering the newest entries upwards (seq is not part of the hashed content), which
is exactly what a sequence skip after a crash produces: intact hash links, missing numbers.
"""
import pytest
from sqlalchemy import delete, select, update

from backend.app.application.iam.audit import GENESIS_HASH, compute_hash, entry_content
from backend.app.infrastructure.iam.db_models import AuditLogEntry
from backend.tests.iam.conftest import SERVICE, soc_token

pytestmark = pytest.mark.asyncio


async def make_entries(rt, n=8):
    async with rt.container.write() as s:
        for i in range(n):
            await rt.container.audit.append(s, event_type="test.entry", subject=f"U{i}", detail={"i": i})


async def seqs(rt):
    async with rt.container.read() as s:
        return list((await s.execute(select(AuditLogEntry.seq).order_by(AuditLogEntry.seq))).scalars())


async def verify(rt):
    async with rt.container.read() as s:
        return await rt.container.audit.verify_chain(s)


async def renumber_tail(rt, from_seq, jump):
    """Shift entries with seq >= from_seq up by `jump` (highest first to avoid key collisions)."""
    async with rt.container.write() as s:
        for q in sorted((x for x in await seqs(rt) if x >= from_seq), reverse=True):
            await s.execute(update(AuditLogEntry).where(AuditLogEntry.seq == q).values(seq=q + jump))


async def test_valid_uninterrupted_chain(rt):
    await make_entries(rt)
    r = await verify(rt)
    assert r.ok and r.checked == 8 and r.problem == ""
    assert r.sequence_gaps == [] and r.first_seq == 1 and r.last_seq == 8
    async with rt.container.read() as s:
        last = await s.get(AuditLogEntry, 8)
    assert r.head_hash == last.hash


async def test_valid_chain_with_a_sequence_gap_is_ok_and_the_gap_is_reported(rt):
    await make_entries(rt)
    await renumber_tail(rt, 5, 32)                         # 1..4, then 37..40 (a crash-style skip of 32)
    assert await seqs(rt) == [1, 2, 3, 4, 37, 38, 39, 40]
    r = await verify(rt)
    assert r.ok and r.checked == 8 and r.first_bad_seq is None
    assert r.sequence_gaps == [{"after_seq": 4, "next_seq": 37, "missing_numbers": 32}]
    assert r.last_seq == 40


async def test_several_gaps_are_all_reported(rt):
    await make_entries(rt)
    await renumber_tail(rt, 7, 10)
    await renumber_tail(rt, 3, 5)
    r = await verify(rt)
    assert r.ok and [(g["after_seq"], g["next_seq"]) for g in r.sequence_gaps] == [(2, 8), (11, 22)]


async def test_deleted_middle_entry_is_detected(rt):
    await make_entries(rt)
    async with rt.container.write() as s:
        await s.execute(delete(AuditLogEntry).where(AuditLogEntry.seq == 4))
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 5 and "prev_hash" in r.problem


async def test_deleted_entry_is_detected_even_beside_a_legitimate_gap(rt):
    await make_entries(rt)
    await renumber_tail(rt, 5, 32)
    async with rt.container.write() as s:
        await s.execute(delete(AuditLogEntry).where(AuditLogEntry.seq == 38))
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 39 and "prev_hash" in r.problem


async def test_modified_entry_is_detected(rt):
    await make_entries(rt)
    async with rt.container.write() as s:
        await s.execute(update(AuditLogEntry).where(AuditLogEntry.seq == 3).values(subject="mallory"))
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 3 and "content" in r.problem


async def test_modified_final_entry_is_detected(rt):
    await make_entries(rt)
    async with rt.container.write() as s:
        await s.execute(update(AuditLogEntry).where(AuditLogEntry.seq == 8).values(detail={"i": 999}))
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 8


async def test_broken_prev_hash_is_detected(rt):
    await make_entries(rt)
    async with rt.container.write() as s:
        row = await s.get(AuditLogEntry, 5)
        row.prev_hash = "f" * 64
        row.hash = compute_hash(row.prev_hash, entry_content(row))     # attacker also fixes the row's own hash
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 5 and "prev_hash" in r.problem


async def test_removed_first_entries_are_detected(rt):
    await make_entries(rt)
    async with rt.container.write() as s:
        await s.execute(delete(AuditLogEntry).where(AuditLogEntry.seq <= 2))
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 3 and "genesis" in r.problem


async def test_reordered_entries_are_detected(rt):
    await make_entries(rt)
    async with rt.container.write() as s:                 # swap the positions of entries 3 and 4
        await s.execute(update(AuditLogEntry).where(AuditLogEntry.seq == 3).values(seq=1000))
        await s.execute(update(AuditLogEntry).where(AuditLogEntry.seq == 4).values(seq=3))
        await s.execute(update(AuditLogEntry).where(AuditLogEntry.seq == 1000).values(seq=4))
    r = await verify(rt)
    assert not r.ok and r.first_bad_seq == 3 and "prev_hash" in r.problem


async def test_first_entry_links_to_genesis(rt):
    await make_entries(rt, 1)
    async with rt.container.read() as s:
        assert (await s.get(AuditLogEntry, 1)).prev_hash == GENESIS_HASH


async def test_verify_endpoint_reports_gaps_without_failing(client, rt):
    await make_entries(rt)
    await renumber_tail(rt, 6, 32)
    lead = await soc_token(client, "lead1")          # sign-in appends one more (linked) entry after the gap
    r = (await client.get("/api/v1/soc/audit/verify", headers=lead)).json()
    assert r["ok"] is True and r["first_bad_seq"] is None and r["problem"] == ""
    assert r["sequence_gaps"] == [{"after_seq": 5, "next_seq": 38, "missing_numbers": 32}]
    assert r["entries_checked"] == 9 and r["head_hash"] and r["last_seq"] == 41
