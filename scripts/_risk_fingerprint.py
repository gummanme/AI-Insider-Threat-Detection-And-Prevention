"""Fingerprint of the Redis risk scores (read-only), used by shadow_validate.py to prove shadow mode changed none."""
import hashlib, redis
r = redis.Redis(host="localhost", port=6379)
keys = sorted(k.decode() for k in r.scan_iter("risk:*"))
h = hashlib.sha256()
for k in keys:
    h.update(k.encode()); h.update(repr(sorted(r.hgetall(k).items())).encode())
print(f"risk_keys={len(keys)} risk_fingerprint={h.hexdigest()[:16]}")
