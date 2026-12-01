"""D3.3a: SOC operator MFA foundations (encryption, codes, enrollment, TOTP replay, recovery codes, reset, races).
Nothing here is wired into sign-in yet; these tests drive SocMfaService directly."""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import timedelta

import pyotp
import pytest
from sqlalchemy import select, text

from backend.app.application.iam.iam_auth import TooManyAttempts, Unauthorized
from backend.app.application.iam.soc_mfa import (
    ENROLL_CODE_GROUPS, RECOVERY_CODE_GROUPS, MfaUnavailable, SocMfaService, match_totp_step,
)
from backend.app.config import Settings
from backend.app.domain.iam.clock import utcnow
from backend.app.domain.iam.entities import Forbidden
from backend.app.infrastructure.iam.db_models import (
    AuditLogEntry, SocMfaEnrollment, SocOperator, SocOperatorMfa, SocRecoveryCode,
)
from backend.app.infrastructure.security.mfa_crypto import (
    MfaCryptoError, MfaKeyring, code_entropy_bits, generate_key, new_code, normalise_code, parse_key,
)
from backend.tests.iam.conftest import PASSWORD

T0 = 1_795_200_000.0            # fixed clock for TOTP (a step boundary: 1_795_200_000 / 30 is whole)


def code_at(secret: str, t: float) -> str:
    return pyotp.TOTP(secret).at(t)


async def enroll(rt, username="lead2", t=T0):
    """Full enrollment with a fresh admin-issued code; returns (secret, recovery codes)."""
    svc = rt.soc_mfa
    async with rt.container.write() as s:
        code = (await svc.issue_enrollment_code(s, username, issued_by="admin1"))["enrollment_code"]
    async with rt.container.write() as s:
        started = await svc.start_enrollment(s, username, code)
    async with rt.container.write() as s:
        done = await svc.confirm_enrollment(s, started["challenge"], code_at(started["secret"], t), now=t)
    return started["secret"], done["recovery_codes"]


async def challenge(rt, username="lead2"):
    async with rt.container.write() as s:
        out = await rt.soc_mfa.begin_verification(s, username)
    assert out["status"] == "mfa_required"
    return out["challenge"]


async def verify(rt, ch, **kw):
    async with rt.container.write() as s:
        return await rt.soc_mfa.verify(s, ch, **kw)


async def verify_isolated(rt, ch, **kw):
    """Own session WITHOUT the container's write lock: lets two calls really overlap (race tests)."""
    async with rt.container.session_factory() as s:
        try:
            out = await rt.soc_mfa.verify(s, ch, **kw)
            await s.commit()
            return "ok", out
        except Unauthorized as exc:
            await s.commit()
            return "refused", exc.message


# ============================================================================ encryption and keys
def test_aes_gcm_round_trip_uses_fresh_nonces_and_hides_plaintext():
    ring = MfaKeyring(generate_key("k1"))
    kid1, b1 = ring.encrypt("JBSWY3DPEHPK3PXP", username="lead1")
    kid2, b2 = ring.encrypt("JBSWY3DPEHPK3PXP", username="lead1")
    assert kid1 == kid2 == "k1" and b1 != b2 and b"JBSWY3DP" not in b1
    assert ring.decrypt(kid1, b1, username="lead1") == "JBSWY3DPEHPK3PXP"


def test_wrong_encryption_key_is_rejected():
    kid, blob = MfaKeyring(generate_key("k1")).encrypt("SECRET", username="lead1")
    with pytest.raises(MfaCryptoError):
        MfaKeyring(generate_key("k1")).decrypt(kid, blob, username="lead1")          # same id, different key
    with pytest.raises(MfaCryptoError):
        MfaKeyring(generate_key("k9")).decrypt(kid, blob, username="lead1")          # unknown key id


@pytest.mark.parametrize("where", ["nonce", "ciphertext", "tag", "truncated"])
def test_tampered_ciphertext_is_rejected(where):
    ring = MfaKeyring(generate_key("k1"))
    kid, blob = ring.encrypt("SECRETSECRET", username="lead1")
    b = bytearray(blob)
    if where == "nonce":
        b[0] ^= 1
    elif where == "ciphertext":
        b[13] ^= 1
    elif where == "tag":
        b[-1] ^= 1
    else:
        b = b[:20]
    with pytest.raises(MfaCryptoError):
        ring.decrypt(kid, bytes(b), username="lead1")


def test_ciphertext_is_bound_to_operator_and_purpose():
    ring = MfaKeyring(generate_key("k1"))
    kid, blob = ring.encrypt("SECRET", username="lead1", purpose="totp")
    with pytest.raises(MfaCryptoError):
        ring.decrypt(kid, blob, username="analyst1", purpose="totp")     # copied to another operator's row
    with pytest.raises(MfaCryptoError):
        ring.decrypt(kid, blob, username="lead1", purpose="pending")     # reused for another purpose


def test_key_rotation_previous_keys_decrypt_only():
    old = generate_key("k1")
    kid, blob = MfaKeyring(old).encrypt("SECRET", username="lead1")
    ring = MfaKeyring(generate_key("k2"), old)
    assert ring.decrypt(kid, blob, username="lead1") == "SECRET"
    assert ring.encrypt("x", username="lead1")[0] == "k2"
    with pytest.raises(MfaCryptoError):
        MfaKeyring(generate_key("k2"), old + "," + old)                  # duplicate key id


def test_key_validation():
    for bad in ("", "nocolon", "k1:short", "bad id!:" + "A" * 43, "k1:" + "A" * 10):
        with pytest.raises(MfaCryptoError):
            parse_key(bad)
    key = generate_key("k1")
    raw_b64 = key.split(":", 1)[1]
    with pytest.raises(MfaCryptoError):
        MfaKeyring(key, secret_key="prefix" + raw_b64)                   # must be independent of SECRET_KEY
    with pytest.raises(ValueError, match="SOC_MFA_ENCRYPTION_KEY"):
        Settings(SOC_MFA_ENCRYPTION_KEY="k1:not-a-key", _env_file=None)
    with pytest.raises(ValueError, match="SOC_MFA_ENCRYPTION_KEY"):
        Settings(ENV="production", SECRET_KEY="x" * 64, SERVICE_API_KEY="s", SOC_SEED_PASSWORD="a",
                 ORG_SEED_PASSWORD="b", IAM_DEMO_ENDPOINTS=False, SOC_MFA_ENCRYPTION_KEY="", _env_file=None)
    assert MfaKeyring(key).fingerprint.startswith("k1:") and raw_b64 not in MfaKeyring(key).fingerprint


def test_codes_are_high_entropy_keyed_and_normalised():
    assert code_entropy_bits(ENROLL_CODE_GROUPS) == 120 and code_entropy_bits(RECOVERY_CODE_GROUPS) == 80
    codes = {new_code(RECOVERY_CODE_GROUPS) for _ in range(500)}
    assert len(codes) == 500 and all(len(c) == 19 and set(c) <= set("ABCDEFGHJKLMNPQRSTUVWXYZ23456789-") for c in codes)
    a, b = MfaKeyring(generate_key("k1")), MfaKeyring(generate_key("k1"))
    h = a.code_hash("ABCD-EFGH", username="lead1", purpose="recovery")
    assert h != b.code_hash("ABCD-EFGH", username="lead1", purpose="recovery")           # keyed: DB copy alone useless
    assert h != a.code_hash("ABCD-EFGH", username="lead2", purpose="recovery")           # operator-bound
    assert a.code_matches(" abcd efgh ", h, username="lead1", purpose="recovery", kid="k1")
    assert normalise_code("ab-cd ef") == "ABCDEF"


# ============================================================================ TOTP
def test_totp_window_and_format():
    secret = pyotp.random_base32(32)
    assert match_totp_step(secret, code_at(secret, T0), T0) == int(T0 // 30)
    assert match_totp_step(secret, code_at(secret, T0 - 30), T0) == int(T0 // 30) - 1     # one step of clock skew
    assert match_totp_step(secret, code_at(secret, T0 - 60), T0) is None                 # two steps: refused
    for bad in ("", "12345", "1234567", "12a456", None):
        assert match_totp_step(secret, bad, T0) is None


# ============================================================================ enrollment codes
@pytest.mark.asyncio
async def test_enrollment_code_is_hashed_single_use_operator_bound(rt):
    svc = rt.soc_mfa
    async with rt.container.write() as s:
        code = (await svc.issue_enrollment_code(s, "lead2", issued_by="admin1"))["enrollment_code"]
    assert len(code) == 29                                                    # 6 groups of 4 + dashes
    async with rt.container.read() as s:
        rows = (await s.execute(select(SocMfaEnrollment))).scalars().all()
    assert len(rows) == 1 and normalise_code(code) not in json.dumps([r.token_hash for r in rows])
    with pytest.raises(Unauthorized):                                          # bound to lead2, not analyst2
        async with rt.container.write() as s:
            await svc.start_enrollment(s, "analyst2", code)
    async with rt.container.write() as s:
        started = await svc.start_enrollment(s, "lead2", code)
    async with rt.container.write() as s:
        await svc.confirm_enrollment(s, started["challenge"], code_at(started["secret"], T0), now=T0)
    with pytest.raises(Unauthorized):                                          # used: cannot start again
        async with rt.container.write() as s:
            await svc.start_enrollment(s, "lead2", code)


@pytest.mark.asyncio
async def test_enrollment_code_expires_and_reissue_revokes_old(rt):
    svc = rt.soc_mfa
    async with rt.container.write() as s:
        old = (await svc.issue_enrollment_code(s, "lead2", issued_by="admin1"))["enrollment_code"]
    async with rt.container.write() as s:
        new = (await svc.issue_enrollment_code(s, "lead2", issued_by="admin1"))["enrollment_code"]
    with pytest.raises(Unauthorized):
        async with rt.container.write() as s:
            await svc.start_enrollment(s, "lead2", old)                        # revoked by the reissue
    async with rt.container.write() as s:
        await s.execute(text("UPDATE soc_mfa_enrollments SET expires_at = :t WHERE revoked_at IS NULL"),
                        {"t": utcnow() - timedelta(seconds=1)})
    with pytest.raises(Unauthorized):
        async with rt.container.write() as s:
            await svc.start_enrollment(s, "lead2", new)                        # expired


@pytest.mark.asyncio
async def test_inactive_operator_cannot_get_or_use_an_enrollment_code(rt):
    svc = rt.soc_mfa
    async with rt.container.write() as s:
        code = (await svc.issue_enrollment_code(s, "analyst2", issued_by="admin1"))["enrollment_code"]
        (await s.get(SocOperator, "analyst2")).is_active = False
    with pytest.raises(Unauthorized):
        async with rt.container.write() as s:
            await svc.start_enrollment(s, "analyst2", code)
    with pytest.raises(Forbidden):
        async with rt.container.write() as s:
            await svc.issue_enrollment_code(s, "analyst2", issued_by="admin1")


# ============================================================================ enrollment
@pytest.mark.asyncio
async def test_enrollment_stores_only_encrypted_secret_and_shows_recovery_codes_once(rt):
    svc = rt.soc_mfa
    async with rt.container.write() as s:
        code = (await svc.issue_enrollment_code(s, "lead2", issued_by="admin1"))["enrollment_code"]
    async with rt.container.write() as s:
        started = await svc.start_enrollment(s, "lead2", code)
    assert started["otpauth_uri"].startswith("otpauth://totp/") and "<svg" in started["qr_svg"]
    assert len(started["secret"]) == 32                                        # 160 bits
    async with rt.container.write() as s:
        done = await svc.confirm_enrollment(s, started["challenge"], code_at(started["secret"], T0), now=T0)
    codes = done["recovery_codes"]
    assert len(codes) == 10 and len(set(codes)) == 10
    async with rt.container.read() as s:
        row = await s.get(SocOperatorMfa, "lead2")
        stored = json.dumps([row.secret_enc, row.secret_kid] +
                            [r.code_hash for r in (await s.execute(select(SocRecoveryCode))).scalars()])
        assert started["secret"] not in stored and not any(normalise_code(c) in stored for c in codes)
        assert svc._decrypt_secret(row) == started["secret"]
        assert (await svc.status(s, "lead2")) | {"enrolled_at": None} == {
            "username": "lead2", "enrolled": True, "enrolled_at": None, "recovery_codes_remaining": 10}
    assert await rt.container.mfa_challenges.get(started["challenge"]) is None   # pending secret destroyed


@pytest.mark.asyncio
async def test_wrong_enrollment_code_attempts_destroy_the_pending_enrollment(rt):
    svc = rt.soc_mfa
    async with rt.container.write() as s:
        code = (await svc.issue_enrollment_code(s, "lead2", issued_by="admin1"))["enrollment_code"]
    async with rt.container.write() as s:
        started = await svc.start_enrollment(s, "lead2", code)
    for _ in range(rt.container.settings.SOC_MFA_CHALLENGE_MAX_ATTEMPTS):
        with pytest.raises((Unauthorized, TooManyAttempts)):
            async with rt.container.write() as s:
                await svc.confirm_enrollment(s, started["challenge"], "000000", now=T0)
    assert await rt.container.mfa_challenges.get(started["challenge"]) is None
    async with rt.container.read() as s:
        assert not await svc.is_enrolled(s, "lead2")


# ============================================================================ verification and replay
@pytest.mark.asyncio
async def test_totp_replay_is_refused(rt):
    secret, _ = await enroll(rt, "lead2", T0)                 # step(T0) was used by the enrollment itself
    with pytest.raises(Unauthorized):
        await verify(rt, await challenge(rt), code=code_at(secret, T0), now=T0)          # replay of that code
    assert (await verify(rt, await challenge(rt), code=code_at(secret, T0 + 30), now=T0 + 30))["method"] == "totp"
    with pytest.raises(Unauthorized):
        await verify(rt, await challenge(rt), code=code_at(secret, T0 + 30), now=T0 + 30)  # same code again
    with pytest.raises(Unauthorized):
        await verify(rt, await challenge(rt), code=code_at(secret, T0), now=T0 + 30)       # older step
    assert (await verify(rt, await challenge(rt), code=code_at(secret, T0 + 60), now=T0 + 60))["username"] == "lead2"


@pytest.mark.asyncio
async def test_concurrent_verification_of_one_challenge_has_exactly_one_winner(rt):
    secret, _ = await enroll(rt, "lead2", T0)
    ch = await challenge(rt)
    good = code_at(secret, T0 + 30)
    results = await asyncio.gather(*[verify_isolated(rt, ch, code=good, now=T0 + 30) for _ in range(5)])
    assert sorted(r[0] for r in results) == ["ok", "refused", "refused", "refused", "refused"], results


@pytest.mark.asyncio
async def test_concurrent_challenges_with_the_same_code_have_exactly_one_winner(rt):
    secret, _ = await enroll(rt, "lead2", T0)
    chs = [await challenge(rt) for _ in range(4)]
    good = code_at(secret, T0 + 30)
    results = await asyncio.gather(*[verify_isolated(rt, c, code=good, now=T0 + 30) for c in chs])
    assert [r[0] for r in results].count("ok") == 1, results                    # TOTP step used once


@pytest.mark.asyncio
async def test_recovery_codes_single_use_including_concurrent_use(rt):
    _, codes = await enroll(rt, "lead2", T0)
    chs = [await challenge(rt) for _ in range(4)]
    results = await asyncio.gather(*[verify_isolated(rt, c, recovery_code=codes[0]) for c in chs])
    assert [r[0] for r in results].count("ok") == 1, results
    with pytest.raises(Unauthorized):
        await verify(rt, await challenge(rt), recovery_code=codes[0])                    # used up
    out = await verify(rt, await challenge(rt), recovery_code=codes[1].lower().replace("-", " "))
    assert out["method"] == "recovery"
    async with rt.container.read() as s:
        assert (await rt.soc_mfa.status(s, "lead2"))["recovery_codes_remaining"] == 8


@pytest.mark.asyncio
async def test_regenerating_recovery_codes_needs_fresh_totp_and_revokes_old(rt):
    secret, old = await enroll(rt, "lead2", T0)
    with pytest.raises(Unauthorized):
        async with rt.container.write() as s:
            await rt.soc_mfa.regenerate_recovery_codes(s, "lead2", code_at(secret, T0), now=T0)   # replayed code
    async with rt.container.write() as s:
        new = await rt.soc_mfa.regenerate_recovery_codes(s, "lead2", code_at(secret, T0 + 30), now=T0 + 30)
    assert len(new) == 10 and not set(new) & set(old)
    with pytest.raises(Unauthorized):
        await verify(rt, await challenge(rt), recovery_code=old[0])
    assert (await verify(rt, await challenge(rt), recovery_code=new[0]))["method"] == "recovery"


@pytest.mark.asyncio
async def test_challenge_rules(rt):
    secret, _ = await enroll(rt, "lead2", T0)
    with pytest.raises(Unauthorized):
        await verify(rt, "not-a-challenge", code=code_at(secret, T0 + 30), now=T0 + 30)
    ch = await challenge(rt)
    with pytest.raises(Unauthorized):                                     # both factors at once: refused
        await verify(rt, ch, code=code_at(secret, T0 + 30), recovery_code="X", now=T0 + 30)
    assert await rt.container.mfa_challenges.claim(ch) and not await rt.container.mfa_challenges.claim(ch)
    await rt.container.mfa_challenges.release(ch)
    async with rt.container.write() as s:
        (await s.get(SocOperator, "lead2")).is_active = False
    with pytest.raises(Unauthorized):                                     # deactivated between steps
        await verify(rt, ch, code=code_at(secret, T0 + 30), now=T0 + 30)


@pytest.mark.asyncio
async def test_mfa_throttle_spans_challenges_and_is_separate_from_employee_mfa(rt):
    await enroll(rt, "lead2", T0)
    for _ in range(rt.container.settings.AUTH_MAX_FAILURES):
        with pytest.raises(Unauthorized):
            await verify(rt, await challenge(rt), code="000000", now=T0 + 30)
    with pytest.raises(TooManyAttempts):
        await verify(rt, await challenge(rt), code="000000", now=T0 + 30)
    r = rt.container.redis
    assert await r.get("authfail:socmfa:lead2") is not None and await r.get("authfail:mfa:lead2") is None


@pytest.mark.asyncio
async def test_not_enrolled_operator_gets_enrollment_required_not_a_challenge(rt):
    async with rt.container.write() as s:
        assert await rt.soc_mfa.begin_verification(s, "analyst2") == {"status": "mfa_enrollment_required"}


@pytest.mark.asyncio
async def test_tampered_stored_secret_fails_closed(rt):
    secret, _ = await enroll(rt, "lead2", T0)
    async with rt.container.write() as s:
        row = await s.get(SocOperatorMfa, "lead2")
        raw = bytearray(__import__("base64").urlsafe_b64decode(row.secret_enc))
        raw[15] ^= 1
        row.secret_enc = __import__("base64").urlsafe_b64encode(bytes(raw)).decode()
    ch = await challenge(rt)
    with pytest.raises(MfaUnavailable):
        await verify(rt, ch, code=code_at(secret, T0 + 30), now=T0 + 30)
    assert await rt.container.mfa_challenges.claim(ch)          # lock was released; nothing was granted


@pytest.mark.asyncio
async def test_wrong_configured_key_fails_closed(rt):
    secret, _ = await enroll(rt, "lead2", T0)
    rt.container.settings = rt.container.settings.model_copy(update={"SOC_MFA_ENCRYPTION_KEY": generate_key("t1")})
    rt.soc_mfa._ring = None                                     # e.g. the key was replaced instead of rotated
    with pytest.raises(MfaUnavailable):
        await verify(rt, await challenge(rt), code=code_at(secret, T0 + 30), now=T0 + 30)


@pytest.mark.asyncio
async def test_missing_key_means_mfa_unavailable_never_a_fallback(rt):
    rt.container.settings = rt.container.settings.model_copy(update={"SOC_MFA_ENCRYPTION_KEY": ""})
    svc = SocMfaService(rt.container)
    with pytest.raises(MfaUnavailable):
        async with rt.container.write() as s:
            await svc.issue_enrollment_code(s, "lead2", issued_by="admin1")


# ============================================================================ admin reset
@pytest.mark.asyncio
async def test_admin_reset_revokes_every_session_and_requires_fresh_enrollment(rt, client):
    secret, codes = await enroll(rt, "lead2", T0)
    for _ in range(2):                                                    # two live sessions (password sign-in;
        assert (await client.post("/api/v1/soc/auth/login",               # MFA is not enforced until D3.3b)
                                  json={"username": "lead2", "password": PASSWORD})).status_code == 200
    assert len(await rt.container.redis.smembers("socsess_user:lead2")) == 2
    async with rt.container.write() as s:
        pending = (await rt.soc_mfa.issue_enrollment_code(s, "lead2", issued_by="admin1"))["enrollment_code"]
    async with rt.container.write() as s:
        out = await rt.soc_mfa.reset(s, "lead2", actor="admin1", reason="lost phone")
    assert out == {"username": "lead2", "sessions_revoked": 2, "recovery_codes_revoked": 10,
                   "enrollment_codes_revoked": 1}
    assert not await rt.container.redis.keys("socsess:*")
    async with rt.container.read() as s:
        row = await s.get(SocOperatorMfa, "lead2")
        assert row.secret_enc is None and row.reset_by == "admin1" and not await rt.soc_mfa.is_enrolled(s, "lead2")
    async with rt.container.write() as s:
        assert (await rt.soc_mfa.begin_verification(s, "lead2"))["status"] == "mfa_enrollment_required"
    with pytest.raises(Unauthorized):
        async with rt.container.write() as s:
            await rt.soc_mfa.start_enrollment(s, "lead2", pending)          # code issued before the reset
    await enroll(rt, "lead2", T0 + 300)                                    # fresh enrollment works


@pytest.mark.asyncio
async def test_reset_rules(rt):
    with pytest.raises(Forbidden):
        async with rt.container.write() as s:
            await rt.soc_mfa.reset(s, "admin1", actor="admin1", reason="x")          # never on oneself
    with pytest.raises(Forbidden):
        async with rt.container.write() as s:
            await rt.soc_mfa.reset(s, "lead2", actor="admin1", reason="  ")          # reason required


# ============================================================================ audit and logs
@pytest.mark.asyncio
async def test_audit_trail_without_secrets_and_chain_valid(rt):
    secret, codes = await enroll(rt, "lead2", T0)
    await verify(rt, await challenge(rt), code=code_at(secret, T0 + 30), now=T0 + 30)
    await verify(rt, await challenge(rt), recovery_code=codes[0])
    with pytest.raises(Unauthorized):
        await verify(rt, await challenge(rt), code="123456", now=T0 + 60)
    async with rt.container.write() as s:
        await rt.soc_mfa.reset(s, "lead2", actor="admin1", reason="test")
    async with rt.container.read() as s:
        entries = (await s.execute(select(AuditLogEntry).order_by(AuditLogEntry.seq))).scalars().all()
        assert (await rt.container.audit.verify_chain(s)).ok
    events = [e.event_type for e in entries]
    for ev in ("soc.mfa_enrollment_issued", "soc.mfa_enroll_started", "soc.mfa_enrolled", "soc.mfa_challenge",
               "soc.mfa_verified", "soc.recovery_code_used", "soc.mfa_failed", "soc.mfa_reset"):
        assert ev in events, ev
    dump = json.dumps([e.detail for e in entries])
    assert secret not in dump and not any(normalise_code(c) in dump.replace("-", "") for c in codes)
    assert "otpauth" not in dump


def test_log_redaction_covers_mfa_material():
    from backend.app.infrastructure.logging.logger import RedactSecretsFilter, redact
    assert redact("otpauth://totp/SOC:lead1?secret=ABC&issuer=x") == "otpauth://[REDACTED]"
    assert redact("a?secret=ABC&recovery_code=AB-CD&enrollment_code=X&challenge=Y") == \
        "a?secret=[REDACTED]&recovery_code=[REDACTED]&enrollment_code=[REDACTED]&challenge=[REDACTED]"
    rec = logging.LogRecord("app", logging.INFO, __file__, 1,
                            {"event": "x", "secret": "JBSWY3DP", "recovery_codes": ["A"], "status_code": 200},
                            None, None)
    RedactSecretsFilter().filter(rec)
    assert rec.msg == {"event": "x", "secret": "[REDACTED]", "recovery_codes": "[REDACTED]", "status_code": 200}


# ============================================================================ scope of D3.3a
@pytest.mark.asyncio
async def test_d3_3a_does_not_change_sign_in_yet(client, rt):
    """Foundations only: SOC_MFA_REQUIRED is off and password sign-in behaves as before (D3.3b enforces MFA)."""
    assert rt.container.settings.SOC_MFA_REQUIRED is False
    r = await client.post("/api/v1/soc/auth/login", json={"username": "lead2", "password": PASSWORD})
    assert r.status_code == 200 and "access_token" in r.json()


def test_orm_tables_match_migration_0007():
    import importlib.util
    from pathlib import Path

    from backend.app.infrastructure.database.connection import Base
    path = Path(__file__).resolve().parents[2] / "alembic" / "versions" / "0007_soc_mfa.py"
    src = path.read_text(encoding="utf-8")
    for table in ("soc_operator_mfa", "soc_recovery_codes", "soc_mfa_enrollments"):
        cols = set(Base.metadata.tables[table].columns.keys())
        assert all(f'sa.Column("{c}"' in src for c in cols), table
    spec = importlib.util.spec_from_file_location("m0007", path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.down_revision == "0006_risk_history" and m.revision == "0007_soc_mfa"
