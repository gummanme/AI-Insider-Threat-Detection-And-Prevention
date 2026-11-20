"""Synthetic geo-IP.

CERT carries no network or location data. To demonstrate "new country" and
"impossible travel" the prototype assigns every functional unit a home office and
resolves IPs through a small hand-written table. Everything here is simulated.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass


@dataclass(frozen=True)
class GeoPoint:
    city: str
    country: str
    lat: float
    lon: float


OFFICES: dict[str, GeoPoint] = {
    "Seattle": GeoPoint("Seattle", "US", 47.6062, -122.3321),
    "Austin": GeoPoint("Austin", "US", 30.2672, -97.7431),
    "Boston": GeoPoint("Boston", "US", 42.3601, -71.0589),
    "Atlanta": GeoPoint("Atlanta", "US", 33.7490, -84.3880),
    "Chicago": GeoPoint("Chicago", "US", 41.8781, -87.6298),
    "Denver": GeoPoint("Denver", "US", 39.7392, -104.9903),
}

# External locations used by the replay to inject anomalies.
REMOTE: dict[str, GeoPoint] = {
    "Lagos": GeoPoint("Lagos", "NG", 6.5244, 3.3792),
    "Frankfurt": GeoPoint("Frankfurt", "DE", 50.1109, 8.6821),
    "Moscow": GeoPoint("Moscow", "RU", 55.7558, 37.6173),
    "Singapore": GeoPoint("Singapore", "SG", 1.3521, 103.8198),
    "Bengaluru": GeoPoint("Bengaluru", "IN", 12.9716, 77.5946),
    "Sao Paulo": GeoPoint("Sao Paulo", "BR", -23.5505, -46.6333),
}

# Office IPs are 10.<office_index>.x.x; external IPs come from documentation ranges.
_OFFICE_ORDER = list(OFFICES)
_REMOTE_PREFIX = {
    "203.0.113.": "Lagos",
    "198.51.100.": "Frankfurt",
    "192.0.2.": "Moscow",
    "100.64.1.": "Singapore",
    "100.64.2.": "Bengaluru",
    "100.64.3.": "Sao Paulo",
}


def office_for_unit(functional_unit: str) -> GeoPoint:
    digest = hashlib.sha256(functional_unit.encode()).digest()
    return OFFICES[_OFFICE_ORDER[digest[0] % len(_OFFICE_ORDER)]]


def office_ip(office: GeoPoint, seed: str) -> str:
    idx = _OFFICE_ORDER.index(office.city) + 1
    h = hashlib.sha256(seed.encode()).digest()
    return f"10.{idx}.{h[0] % 250 + 1}.{h[1] % 250 + 1}"


def remote_ip(city: str, seed: str) -> str:
    prefix = next(p for p, c in _REMOTE_PREFIX.items() if c == city)
    return f"{prefix}{hashlib.sha256(seed.encode()).digest()[0] % 250 + 1}"


def locate(ip: str) -> GeoPoint | None:
    """Resolve an IP to a point, or None if unknown."""
    if not ip:
        return None
    if ip.startswith("10."):
        try:
            idx = int(ip.split(".")[1]) - 1
            return OFFICES[_OFFICE_ORDER[idx]]
        except (ValueError, IndexError):
            return None
    for prefix, city in _REMOTE_PREFIX.items():
        if ip.startswith(prefix):
            return REMOTE[city]
    return None
