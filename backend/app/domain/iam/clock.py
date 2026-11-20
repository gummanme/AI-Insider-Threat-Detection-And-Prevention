"""Time helpers. All IAM timestamps are naive UTC (matches the existing schema)."""
from datetime import datetime, timezone


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def to_naive_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def iso(value: datetime | None) -> str | None:
    """ISO-8601 with a Z suffix so browsers parse it as UTC."""
    return None if value is None else value.isoformat(timespec="seconds") + "Z"
