from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RateLimitKind(StrEnum):
    """Which limit a RateLimitError ran into."""

    API_QUOTA = "api_quota"
    """The key's requests per 24 hours."""
    DAILY_SCANS = "daily_scans"
    """The plan's scans per day."""
    CONCURRENT_SCANS = "concurrent_scans"
    """Too many scans running at once."""
    TARGET = "target"
    """Too many scans of one target domain."""
    BULK = "bulk"
    """Too many bulk requests."""
    OTHER = "other"
    """A short-term limit, or one the server did not name."""
