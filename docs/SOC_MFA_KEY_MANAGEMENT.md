# SOC MFA encryption key: handling, backup and recovery

SOC operators' TOTP secrets are stored only in encrypted form, in table `soc_operator_mfa`. They are encrypted with AES-256-GCM using `SOC_MFA_ENCRYPTION_KEY`. Recovery codes and enrollment codes are stored as keyed hashes (HMAC-SHA256), using a sub-key derived from the same key.

## Rules
* **Where the key lives.** Only in the environment: `.env` locally, which Git ignores, or the deployment's secret store.
  * It is **never** committed.
  * It is never written to the database.
  * It is never logged, and never printed by any tool in this repository.
* **Independent of `SECRET_KEY`.** It must not equal or contain `SECRET_KEY`; the settings check refuses to start otherwise. Rotating `SECRET_KEY` (which signs session tokens) does not affect MFA.
* **Format:** `<key id>:<base64url of 32 random bytes>`, for example `k1:…`. Generate one with:
  `python -c "from backend.app.infrastructure.security.mfa_crypto import generate_key; print(generate_key('k1'))"`
  Run this in a private terminal and paste the result straight into the secret store.
* **Production:** the application refuses to start in production without the key.
* **Fingerprint.** To confirm which key is loaded without revealing it, compare fingerprints. The fingerprint is the key id plus the first 12 hex digits of SHA-256(key). The current key's fingerprint is `k1:83cd8f3b186b`.

## Backup (do this now)
1. Copy the `SOC_MFA_ENCRYPTION_KEY=` line from `.env` into an offline store you control, such as a password manager entry or a sealed printed copy kept with the other recovery material. Do **not** put it in the same place as the database dumps.
2. Record the fingerprint next to it, so a restored key can be checked.
3. Database backups (`db_backups/…`) contain only ciphertext and hashes. Without the key they cannot reveal secrets or codes. With the key they can, so the key and the dumps must be stored apart.

## Recovery scenarios
* **`.env` lost, key backed up:** restore the line, restart the backend, and check that the fingerprint matches.
* **Key lost, no backup:** stored secrets and codes can no longer be read or checked. Verification fails closed: MFA is reported unavailable, and nobody is let in on password alone.
  * **Recovery:** generate a new key (for example `k2:…`), then give every enrolled operator a CLI MFA reset (D3.3b), which also ends their sessions.
  * Issue new enrollment codes and have each operator enroll again.
  * Old rows remain for the audit trail; their contents become unreadable.
* **Key suspected leaked:** rotate as below. Then reset and re-enroll every operator, because the old key can decrypt the existing secrets.
* **Planned rotation:**
  1. Set the new key as `SOC_MFA_ENCRYPTION_KEY=k2:…`.
  2. Move the old key to `SOC_MFA_PREVIOUS_KEYS=k1:…`, which is only used for reading existing data.
  3. New secrets and codes use `k2`; existing ones remain readable with `k1`.
  4. Once every operator has re-enrolled (or a re-encryption job has run; not built yet), remove `k1`.

## Wrong key loaded
If the configured key does not match the stored data (for example a different key with the same id), decryption fails. The service then returns "MFA unavailable" (HTTP 503) for that operator and never grants access. Fix the configuration, or reset that operator.
