"""Encryption and hashing for SOC operator MFA (Phase D3.3).

* TOTP secrets are encrypted with AES-256-GCM. The key comes ONLY from the environment (SOC_MFA_ENCRYPTION_KEY),
  is separate from SECRET_KEY and is never stored in Git or the database. Each ciphertext records the id of the key
  that produced it, so keys can be rotated (old keys stay usable for decryption via SOC_MFA_PREVIOUS_KEYS).
* The associated data binds a ciphertext to one operator and one purpose: a secret copied to another operator's
  row, or reused for another purpose, fails to decrypt.
* Recovery and enrollment codes are high-entropy random strings. Only a keyed hash (HMAC-SHA256 with a sub-key
  derived from the encryption key) is stored, so a database copy alone does not allow offline guessing.

Key format: "<key id>:<base64url of 32 random bytes>", e.g. "k1:..." (generate with `generate_key("k1")`).
Nothing here logs or returns key material.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KID = re.compile(r"^[A-Za-z0-9_-]{1,16}$")
_NONCE_BYTES = 12
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"      # 32 symbols, no 0/O/1/I: 5 bits each


class MfaCryptoError(Exception):
    """Wrong key, unknown key id, tampered or mis-bound ciphertext, or a malformed key. Never carries key material."""


@dataclass(frozen=True)
class _Key:
    kid: str
    raw: bytes

    def hmac_key(self) -> bytes:
        # Sub-key for hashing codes, so the AES key itself is never used for two purposes.
        return hmac.new(self.raw, b"soc-mfa/code-hmac/v1", hashlib.sha256).digest()

    def fingerprint(self) -> str:
        """Safe to show: key id + first 12 hex digits of SHA-256(key). Lets an operator confirm which key is loaded."""
        return f"{self.kid}:{hashlib.sha256(self.raw).hexdigest()[:12]}"


def generate_key(kid: str = "k1") -> str:
    if not _KID.match(kid):
        raise MfaCryptoError("invalid key id")
    return f"{kid}:{base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')}"


def parse_key(value: str) -> _Key:
    value = (value or "").strip()
    if ":" not in value:
        raise MfaCryptoError("key must look like '<id>:<base64url 32 bytes>'")
    kid, b64 = value.split(":", 1)
    if not _KID.match(kid):
        raise MfaCryptoError("invalid key id")
    try:
        raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
    except Exception as exc:  # noqa: BLE001
        raise MfaCryptoError("key is not valid base64url") from exc
    if len(raw) != 32:
        raise MfaCryptoError("key must be 32 bytes (AES-256)")
    return _Key(kid, raw)


class MfaKeyring:
    """The current key (encrypts, hashes) plus previous keys (decrypt / verify only)."""

    def __init__(self, current: str, previous: str = "", *, secret_key: str | None = None) -> None:
        self.current = parse_key(current)
        self._keys = {self.current.kid: self.current}
        for item in [p for p in (previous or "").split(",") if p.strip()]:
            k = parse_key(item)
            if k.kid in self._keys:
                raise MfaCryptoError(f"duplicate key id {k.kid!r}")
            self._keys[k.kid] = k
        if secret_key is not None:
            sk = secret_key.encode()
            for k in self._keys.values():
                if k.raw == sk or base64.urlsafe_b64encode(k.raw).decode().rstrip("=") in secret_key:
                    raise MfaCryptoError("the MFA key must be independent of SECRET_KEY")

    @property
    def fingerprint(self) -> str:
        return self.current.fingerprint()

    def _get(self, kid: str) -> _Key:
        try:
            return self._keys[kid]
        except KeyError:
            raise MfaCryptoError(f"unknown key id {kid!r}") from None

    @staticmethod
    def _aad(username: str, purpose: str) -> bytes:
        return f"soc-mfa/v1|{purpose}|{username}".encode()

    # ------------------------------------------------------------------ secrets
    def encrypt(self, plaintext: str, *, username: str, purpose: str = "totp") -> tuple[str, bytes]:
        """-> (key id, nonce || ciphertext+tag)."""
        nonce = os.urandom(_NONCE_BYTES)
        ct = AESGCM(self.current.raw).encrypt(nonce, plaintext.encode(), self._aad(username, purpose))
        return self.current.kid, nonce + ct

    def decrypt(self, kid: str, blob: bytes, *, username: str, purpose: str = "totp") -> str:
        if not blob or len(blob) < _NONCE_BYTES + 16:
            raise MfaCryptoError("ciphertext is malformed")
        key = self._get(kid)
        try:
            pt = AESGCM(key.raw).decrypt(bytes(blob[:_NONCE_BYTES]), bytes(blob[_NONCE_BYTES:]),
                                         self._aad(username, purpose))
        except InvalidTag:
            raise MfaCryptoError("decryption failed (wrong key, tampered data or wrong operator)") from None
        return pt.decode()

    # ------------------------------------------------------------------ codes
    def code_hash(self, code: str, *, username: str, purpose: str, kid: str | None = None) -> str:
        key = self._get(kid) if kid else self.current
        msg = f"{purpose}|{username}|{normalise_code(code)}".encode()
        return hmac.new(key.hmac_key(), msg, hashlib.sha256).hexdigest()

    def code_matches(self, code: str, stored_hash: str, *, username: str, purpose: str, kid: str) -> bool:
        try:
            candidate = self.code_hash(code, username=username, purpose=purpose, kid=kid)
        except MfaCryptoError:
            return False
        return hmac.compare_digest(candidate, stored_hash)


def new_code(groups: int, group_len: int = 4) -> str:
    """Random code from a 32-symbol alphabet: 5 bits per symbol, e.g. groups=4 -> 80 bits ("ABCD-EFGH-JKLM-NPQR")."""
    return "-".join("".join(secrets.choice(_CODE_ALPHABET) for _ in range(group_len)) for _ in range(groups))


def code_entropy_bits(groups: int, group_len: int = 4) -> int:
    return groups * group_len * 5


def normalise_code(code: str) -> str:
    """Case-insensitive, ignores spaces and dashes, so a code can be typed loosely."""
    return re.sub(r"[\s-]", "", (code or "")).upper()
