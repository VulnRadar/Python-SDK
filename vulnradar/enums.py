from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"
    """A level this version of the SDK does not know."""


class ScanState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    """Also the state of a cancelled scan."""


class Scanner(StrEnum):
    """Scanner categories. All but ACTIVE_PROBES run by default.

    ACTIVE_PROBES needs a verified domain. A single probe is chosen with a name
    such as ``active-probes:xss``.

    Newer probes run only when you name them: ``path-traversal``, ``sqli-boolean`` and
    ``crlf-injection`` need server 4.1, ``xss-parameter`` needs 4.2.5 and ``sqli-time``,
    which makes the site's database pause for up to two seconds, needs 4.2.6. A server
    before 4.2 does not refuse a probe it lacks: it leaves it out without a word.
    """

    HEADERS = "headers"
    SSL = "ssl"
    TLS = "tls"
    CONTENT = "content"
    COOKIES = "cookies"
    CONFIGURATION = "configuration"
    INFORMATION_DISCLOSURE = "information-disclosure"
    DNS = "dns"
    EMAIL = "email"
    API = "api"
    CODE = "code"
    SECRETS_EXTENDED = "secrets-extended"
    VIBE_CODE = "vibe-code"
    CLIENT_SIDE = "client-side"
    SUPPLY_CHAIN = "supply-chain"
    HOST_VALIDATION = "host-validation"
    REPUTATION = "reputation"
    ACTIVE_PROBES = "active-probes"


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


class ReportFormat(StrEnum):
    """What a scan report can be downloaded as."""

    JSON = "json"
    SARIF = "sarif"
    PDF = "pdf"
    MARKDOWN = "md"
    COMPLIANCE = "compliance"
    CSV = "csv"
