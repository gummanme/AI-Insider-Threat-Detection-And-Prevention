"""SOC operator MFA: TOTP enrollment, verification, recovery codes, admin reset (Phase D3.3).

D3.3a provides the foundations only. Nothing here is wired into sign-in yet and SOC_MFA_REQUIRED is not enforced;
D3.3b connects it to /soc/auth/login and the CLI.

Security properties
* Enrollment needs an admin-issued enrollment code: high entropy (120 bits), single use, bound to one operator,
  time-limited, stored only as a keyed hash. Password alone can never attach an authenticator.
* TOTP secrets: 160 random bits (never derived from SECRET_KEY), stored only AES-256-GCM encrypted and bound to the
  operator. A pending secret (between "start" and "confirm") lives encrypted in Redis for SOC_MFA_PENDING_SECONDS.
* Replay: the newest accepted 30-second step is stored; the update is conditional (`last_used_step < step`), so a code
  is accepted once even when two requests race.
* Recovery codes: 80 bits each, keyed hash only, shown once, single use via a conditional update.
* Brute force: per-operator throttle `socmfa:<username>` across all challenges, plus a per-challenge attempt limit;
  a per-challenge lock means two concurrent requests can never both pass one challenge.
* Admin reset: never on one's own account; clears the secret, revokes recovery and enrollment codes, revokes every
  session of the operator, and requires fresh enrollment.
* Codes, secrets and setup links are never logged or put in audit details.
"""
from __future__ import annotations

import base64
import hmac
import time
import uuid
from datetime import timedelta
from typing import Any

import pyotp
from sqlalchemy import select, update

from backend.app.application.iam.iam_auth import Unauthorized, guard_attempts
from backend.app.domain.iam.clock import utcnow
from backend.app.domain.iam.entities import Forbidden, IamError, NotFound
from backend.app.infrastructure.iam.container import IamContainer
from backend.app.infrastructure.iam.db_models import (
    SocMfaEnrollment, SocOperator, SocOperatorMfa, SocRecoveryCode,
)
from backend.app.infrastructure.security.mfa_crypto import (
    MfaCryptoError, MfaKeyring, code_entropy_bits, new_code, normalise_code,
)

TOTP_PERIOD = 30
TOTP_DIGITS = 6
ENROLL_CODE_GROUPS = 6            # 6 x 4 symbols x 5 bits = 120 bits
RECOVERY_CODE_GROUPS = 4          # 4 x 4 symbols x 5 bits = 80 bits
PURPOSE_ENROLL = "enroll"
PURPOSE_RECOVERY = "recovery"


class MfaUnavailable(IamError):
    """No (valid) SOC_MFA_ENCRYPTION_KEY: MFA cannot be used. Never falls back to password-only."""
    status_code = 503


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode())


def totp_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // TOTP_PERIOD)


def match_totp_step(secret: str, code: str, now: float | None = None, window: int = 1) -> int | None:
    """The 30-second step (current +/- window) whose code equals `code`, else None. Constant-time comparison."""
    code = (code or "").strip()
    if len(code) != TOTP_DIGITS or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_PERIOD)
    current = totp_step(now)
    for step in range(current - window, current + window + 1):
        if hmac.compare_digest(totp.at(step * TOTP_PERIOD), code):
            return step
    return None


class SocMfaService:
    def __init__(self, container: IamContainer) -> None:
        self.c = container
        self._ring: MfaKeyring | None = None

    # ------------------------------------------------------------------ plumbing
    @property
    def keyring(self) -> MfaKeyring:
        s = self.c.settings
        if self._ring is None:
            if not s.SOC_MFA_ENCRYPTION_KEY:
                raise MfaUnavailable("SOC MFA is not configured (SOC_MFA_ENCRYPTION_KEY is missing)")
            try:
                self._ring = MfaKeyring(s.SOC_MFA_ENCRYPTION_KEY, s.SOC_MFA_PREVIOUS_KEYS, secret_key=s.SECRET_KEY)
            except MfaCryptoError as exc:
                raise MfaUnavailable(f"SOC MFA key is invalid: {exc}") from None
        return self._ring

    async def _operator(self, session, username: str) -> SocOperator:
        op = await session.get(SocOperator, username)
        if op is None:
            raise NotFound("Unknown operator")
        return op

    async def _audit(self, session, event: str, *, actor: str, subject: str, detail: dict[str, Any],
                     actor_type: str = "analyst", automatic: bool = False) -> None:
        await self.c.audit.append(session, event_type=event, actor=actor, actor_type=actor_type, subject=subject,
                                  automatic=automatic, detail=detail)

    def _decrypt_secret(self, row: SocOperatorMfa) -> str:
        """Fails closed: a wrong key or a tampered row makes MFA unavailable for this operator (503), never a pass."""
        try:
            return self.keyring.decrypt(row.secret_kid or "", _b64d(row.secret_enc or ""), username=row.username,
                                        purpose="totp")
        except (MfaCryptoError, ValueError):
            raise MfaUnavailable("The stored authenticator cannot be read (wrong key or altered data); "
                                 "an administrator must check the MFA key or reset this operator") from None

    # ------------------------------------------------------------------ status
    async def status(self, session, username: str) -> dict[str, Any]:
        row = await session.get(SocOperatorMfa, username)
        enrolled = bool(row and row.secret_enc)
        remaining = 0
        if enrolled:
            remaining = len((await session.execute(select(SocRecoveryCode.id).where(
                SocRecoveryCode.username == username, SocRecoveryCode.used_at.is_(None),
                SocRecoveryCode.revoked_at.is_(None)))).all())
        return {"username": username, "enrolled": enrolled,
                "enrolled_at": row.enrolled_at.isoformat() if enrolled and row.enrolled_at else None,
                "recovery_codes_remaining": remaining}

    async def is_enrolled(self, session, username: str) -> bool:
        row = await session.get(SocOperatorMfa, username)
        return bool(row and row.secret_enc)

    # ------------------------------------------------------------------ enrollment codes (admin, CLI in D3.3b)
    async def issue_enrollment_code(self, session, username: str, *, issued_by: str) -> dict[str, Any]:
        """New one-time enrollment code for `username`; any unused earlier code is revoked. Returned ONCE."""
        op = await self._operator(session, username)
        if not op.is_active:
            raise Forbidden("Operator is not active")
        ring, now = self.keyring, utcnow()
        await session.execute(update(SocMfaEnrollment).where(
            SocMfaEnrollment.username == username, SocMfaEnrollment.used_at.is_(None),
            SocMfaEnrollment.revoked_at.is_(None)).values(revoked_at=now).execution_options(synchronize_session=False))
        code = new_code(ENROLL_CODE_GROUPS)
        expires = now + timedelta(hours=self.c.settings.SOC_MFA_ENROLLMENT_HOURS)
        session.add(SocMfaEnrollment(username=username, token_kid=ring.current.kid,
                                     token_hash=ring.code_hash(code, username=username, purpose=PURPOSE_ENROLL),
                                     issued_by=issued_by, issued_at=now, expires_at=expires))
        await session.flush()
        await self._audit(session, "soc.mfa_enrollment_issued", actor=issued_by, actor_type="admin", subject=username,
                          detail={"expires_at": expires.isoformat(timespec="seconds"),
                                  "entropy_bits": code_entropy_bits(ENROLL_CODE_GROUPS)})
        return {"enrollment_code": code, "expires_at": expires}

    async def _find_enrollment(self, session, username: str, code: str) -> SocMfaEnrollment | None:
        rows = (await session.execute(select(SocMfaEnrollment).where(
            SocMfaEnrollment.username == username, SocMfaEnrollment.used_at.is_(None),
            SocMfaEnrollment.revoked_at.is_(None), SocMfaEnrollment.expires_at > utcnow()))).scalars().all()
        found = None
        for row in rows:          # compare every candidate (constant work per row; no early exit on a match)
            if self.keyring.code_matches(code, row.token_hash, username=username, purpose=PURPOSE_ENROLL,
                                         kid=row.token_kid):
                found = row
        return found

    # ------------------------------------------------------------------ enrollment
    async def start_enrollment(self, session, username: str, enrollment_code: str) -> dict[str, Any]:
        """Checks the enrollment code (without using it up) and creates a pending secret.
        D3.3b calls this only after the operator's password has been verified."""
        key = f"socmfa:{username}"
        await guard_attempts(self.c, session, key, actor=username, actor_type="analyst")
        op = await self._operator(session, username)
        row = await self._find_enrollment(session, username, enrollment_code) if op.is_active else None
        if row is None:
            failures = await self.c.auth_throttle.fail(key)
            await self._audit(session, "soc.mfa_enroll_failed", actor=username, subject=username,
                              detail={"reason": "invalid, used, expired or revoked enrollment code",
                                      "failed_attempts": failures})
            raise Unauthorized("Enrollment code is not valid")
        ring = self.keyring
        secret = pyotp.random_base32(32)                                    # 32 base32 chars = 160 bits
        kid, blob = ring.encrypt(secret, username=username, purpose="pending")
        challenge = await self.c.mfa_challenges.issue(
            username, "enroll", self.c.settings.SOC_MFA_PENDING_SECONDS,
            extra={"pending_kid": kid, "pending_enc": _b64e(blob), "enrollment_id": str(row.id)})
        uri = pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_PERIOD).provisioning_uri(
            name=username, issuer_name=self.c.settings.SOC_MFA_ISSUER)
        await self._audit(session, "soc.mfa_enroll_started", actor=username, subject=username,
                          detail={"enrollment_id": row.id})
        return {"challenge": challenge, "secret": secret, "otpauth_uri": uri, "qr_svg": qr_svg(uri),
                "expires_in": self.c.settings.SOC_MFA_PENDING_SECONDS}

    async def confirm_enrollment(self, session, challenge: str, code: str, *, now: float | None = None) -> dict[str, Any]:
        """First code from the authenticator: stores the secret, uses up the enrollment code, issues recovery codes."""
        store, s = self.c.mfa_challenges, self.c.settings
        data = await store.get(challenge)
        if not data or data.get("kind") != "enroll":
            raise Unauthorized("Enrollment has expired; start again")
        username = data["username"]
        key = f"socmfa:{username}"
        await guard_attempts(self.c, session, key, actor=username, actor_type="analyst")
        if not await store.claim(challenge):
            raise Unauthorized("This enrollment is already being confirmed")
        try:
            op = await self._operator(session, username)
            secret = self.keyring.decrypt(data["pending_kid"], _b64d(data["pending_enc"]), username=username,
                                          purpose="pending")
            step = match_totp_step(secret, code, now) if op.is_active else None
            if step is None:
                attempts = await store.fail(challenge, s.SOC_MFA_CHALLENGE_MAX_ATTEMPTS)
                failures = await self.c.auth_throttle.fail(key)
                await self._audit(session, "soc.mfa_enroll_failed", actor=username, subject=username,
                                  detail={"reason": "wrong code", "challenge_attempts": attempts,
                                          "failed_attempts": failures})
                raise Unauthorized("Code is not correct")
            now_dt = utcnow()
            used = await session.execute(update(SocMfaEnrollment).where(
                SocMfaEnrollment.id == int(data["enrollment_id"]), SocMfaEnrollment.username == username,
                SocMfaEnrollment.used_at.is_(None), SocMfaEnrollment.revoked_at.is_(None),
                SocMfaEnrollment.expires_at > now_dt).values(used_at=now_dt).execution_options(synchronize_session=False))
            if used.rowcount != 1:
                await store.consume(challenge)
                await self._audit(session, "soc.mfa_enroll_failed", actor=username, subject=username,
                                  detail={"reason": "enrollment code already used, revoked or expired"})
                raise Unauthorized("Enrollment code is no longer valid")
            kid, blob = self.keyring.encrypt(secret, username=username, purpose="totp")
            row = await session.get(SocOperatorMfa, username)
            if row is None:
                row = SocOperatorMfa(username=username)
                session.add(row)
            row.secret_kid, row.secret_enc, row.enrolled_at = kid, _b64e(blob), now_dt
            row.last_used_step, row.reset_at, row.reset_by, row.updated_at = step, None, None, now_dt
            await session.flush()
            codes = await self._new_recovery_batch(session, username)
            await store.consume(challenge)
            await self.c.auth_throttle.clear(key)
            await self._audit(session, "soc.mfa_enrolled", actor=username, subject=username,
                              detail={"enrollment_id": int(data["enrollment_id"]), "key_id": kid,
                                      "recovery_codes": len(codes)})
            return {"enrolled": True, "recovery_codes": codes}
        finally:
            await store.release(challenge)

    # ------------------------------------------------------------------ recovery codes
    async def _new_recovery_batch(self, session, username: str) -> list[str]:
        ring, now, batch = self.keyring, utcnow(), uuid.uuid4().hex
        await session.execute(update(SocRecoveryCode).where(
            SocRecoveryCode.username == username, SocRecoveryCode.used_at.is_(None),
            SocRecoveryCode.revoked_at.is_(None)).values(revoked_at=now).execution_options(synchronize_session=False))
        codes = [new_code(RECOVERY_CODE_GROUPS) for _ in range(self.c.settings.SOC_MFA_RECOVERY_CODES)]
        for code in codes:
            session.add(SocRecoveryCode(username=username, batch=batch, code_kid=ring.current.kid, created_at=now,
                                        code_hash=ring.code_hash(code, username=username, purpose=PURPOSE_RECOVERY)))
        await session.flush()
        return codes

    async def regenerate_recovery_codes(self, session, username: str, totp_code: str, *,
                                        now: float | None = None) -> list[str]:
        """Needs a fresh, unused TOTP code. Revokes the old batch; the new codes are returned ONCE."""
        key = f"socmfa:{username}"
        await guard_attempts(self.c, session, key, actor=username, actor_type="analyst")
        if not await self._accept_totp(session, username, totp_code, now):
            failures = await self.c.auth_throttle.fail(key)
            await self._audit(session, "soc.mfa_failed", actor=username, subject=username,
                              detail={"purpose": "regenerate recovery codes", "failed_attempts": failures})
            raise Unauthorized("Code is not correct")
        codes = await self._new_recovery_batch(session, username)
        await self._audit(session, "soc.recovery_codes_regenerated", actor=username, subject=username,
                          detail={"recovery_codes": len(codes)})
        return codes

    async def _use_recovery_code(self, session, username: str, code: str) -> bool:
        rows = (await session.execute(select(SocRecoveryCode).where(
            SocRecoveryCode.username == username, SocRecoveryCode.used_at.is_(None),
            SocRecoveryCode.revoked_at.is_(None)))).scalars().all()
        match = None
        for row in rows:
            if self.keyring.code_matches(code, row.code_hash, username=username, purpose=PURPOSE_RECOVERY,
                                         kid=row.code_kid):
                match = row
        if match is None:
            return False
        res = await session.execute(update(SocRecoveryCode).where(
            SocRecoveryCode.id == match.id, SocRecoveryCode.used_at.is_(None),
            SocRecoveryCode.revoked_at.is_(None)).values(used_at=utcnow()).execution_options(synchronize_session=False))
        return res.rowcount == 1

    # ------------------------------------------------------------------ TOTP
    async def _accept_totp(self, session, username: str, code: str, now: float | None = None) -> bool:
        row = await session.get(SocOperatorMfa, username)
        if row is None or not row.secret_enc:
            return False
        step = match_totp_step(self._decrypt_secret(row), code, now)
        if step is None:
            return False
        res = await session.execute(update(SocOperatorMfa).where(
            SocOperatorMfa.username == username, SocOperatorMfa.secret_enc.is_not(None),
            (SocOperatorMfa.last_used_step.is_(None)) | (SocOperatorMfa.last_used_step < step),
        ).values(last_used_step=step, updated_at=utcnow()).execution_options(synchronize_session=False))
        return res.rowcount == 1             # 0: this step (or a newer one) was already used -> replay refused

    # ------------------------------------------------------------------ sign-in second factor (wired in D3.3b)
    async def begin_verification(self, session, username: str) -> dict[str, Any]:
        """After the password has been accepted. Returns the next step; never tokens."""
        s = self.c.settings
        if not await self.is_enrolled(session, username):
            return {"status": "mfa_enrollment_required"}
        challenge = await self.c.mfa_challenges.issue(username, "verify", s.SOC_MFA_CHALLENGE_SECONDS)
        await self._audit(session, "soc.mfa_challenge", actor=username, subject=username, detail={})
        return {"status": "mfa_required", "challenge": challenge, "expires_in": s.SOC_MFA_CHALLENGE_SECONDS}

    async def verify(self, session, challenge: str, *, code: str | None = None, recovery_code: str | None = None,
                     now: float | None = None) -> dict[str, Any]:
        """Second factor for a `verify` challenge. Success -> {"username", "method"}; the caller then opens the
        session. Every failure counts against the challenge and the operator's MFA throttle."""
        store, s = self.c.mfa_challenges, self.c.settings
        data = await store.get(challenge)
        if not data or data.get("kind") != "verify":
            raise Unauthorized("Sign-in has expired; enter your password again")
        username = data["username"]
        key = f"socmfa:{username}"
        await guard_attempts(self.c, session, key, actor=username, actor_type="analyst")
        if not await store.claim(challenge):
            raise Unauthorized("This sign-in is already being verified")
        try:
            op = await self._operator(session, username)
            ok, method = False, "totp" if code else "recovery"
            if op.is_active and code and not recovery_code:
                ok = await self._accept_totp(session, username, code, now)
            elif op.is_active and recovery_code and not code and await self.is_enrolled(session, username):
                ok = await self._use_recovery_code(session, username, normalise_code(recovery_code))
            if not ok:
                attempts = await store.fail(challenge, s.SOC_MFA_CHALLENGE_MAX_ATTEMPTS)
                failures = await self.c.auth_throttle.fail(key)
                await self._audit(session, "soc.mfa_failed", actor=username, subject=username,
                                  detail={"method": method, "challenge_attempts": attempts,
                                          "failed_attempts": failures})
                raise Unauthorized("Code is not correct")
            if not await store.consume(challenge):
                raise Unauthorized("Sign-in has expired; enter your password again")
            await self.c.auth_throttle.clear(key)
            if method == "recovery":
                left = (await self.status(session, username))["recovery_codes_remaining"]
                await self._audit(session, "soc.recovery_code_used", actor=username, subject=username,
                                  detail={"recovery_codes_remaining": left})
            await self._audit(session, "soc.mfa_verified", actor=username, subject=username, detail={"method": method})
            return {"username": username, "method": method}
        finally:
            await store.release(challenge)

    # ------------------------------------------------------------------ admin reset (CLI only, D3.3b)
    async def reset(self, session, username: str, *, actor: str, reason: str) -> dict[str, Any]:
        """Clears the authenticator and all codes, ends every session of the operator; fresh enrollment needed."""
        if not reason or not reason.strip():
            raise Forbidden("A reason is required")
        if actor == username:
            raise Forbidden("An operator cannot reset their own MFA")
        await self._operator(session, username)
        now = utcnow()
        row = await session.get(SocOperatorMfa, username)
        had_secret = bool(row and row.secret_enc)
        if row is not None:
            row.secret_kid = row.secret_enc = row.enrolled_at = row.last_used_step = None
            row.reset_at, row.reset_by, row.updated_at = now, actor, now
        codes = await session.execute(update(SocRecoveryCode).where(
            SocRecoveryCode.username == username, SocRecoveryCode.used_at.is_(None),
            SocRecoveryCode.revoked_at.is_(None)).values(revoked_at=now).execution_options(synchronize_session=False))
        enrolls = await session.execute(update(SocMfaEnrollment).where(
            SocMfaEnrollment.username == username, SocMfaEnrollment.used_at.is_(None),
            SocMfaEnrollment.revoked_at.is_(None)).values(revoked_at=now).execution_options(synchronize_session=False))
        sessions = await self.c.soc_sessions.revoke_all(username)
        await session.flush()
        await self._audit(session, "soc.mfa_reset", actor=actor, actor_type="admin", subject=username,
                          detail={"reason": reason.strip()[:200], "had_authenticator": had_secret,
                                  "recovery_codes_revoked": codes.rowcount, "enrollment_codes_revoked": enrolls.rowcount,
                                  "sessions_revoked": sessions})
        return {"username": username, "sessions_revoked": sessions, "recovery_codes_revoked": codes.rowcount,
                "enrollment_codes_revoked": enrolls.rowcount}


def qr_svg(uri: str) -> str:
    """Setup QR code drawn on the server (segno); the secret never goes to a third-party QR service."""
    import io

    import segno
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", scale=4, border=2, xmldecl=False, svgns=True)
    return buf.getvalue().decode("utf-8")
