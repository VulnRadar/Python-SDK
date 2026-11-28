from importlib.metadata import PackageNotFoundError, version

from .client import VulnRadar
from .enums import Severity
from .exceptions import (
    VulnRadarError,
    AuthenticationError,
    BadRequestError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
    ServerError,
    InvalidURLError,
    UnprocessableEntityError,
)
from .models import (
    Finding,
    Summary,
    ScanResult,
    HistoryScan,
    HistoryList,
    DeleteScanResult,
    CrawlPage,
    CrawlInfo,
    CrawlResult,
    DiscoveryResult,
    VersionInfo,
    FindingType,
    FindingTypesResult,
)

try:
    __version__ = version("vulnradar")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "unknown"
del version

__all__ = [
    "VulnRadar",
    "Severity",
    "VulnRadarError",
    "AuthenticationError",
    "BadRequestError",
    "ForbiddenError",
    "NotFoundError",
    "RateLimitError",
    "ServerError",
    "InvalidURLError",
    "UnprocessableEntityError",
    "Finding",
    "Summary",
    "ScanResult",
    "HistoryScan",
    "HistoryList",
    "DeleteScanResult",
    "CrawlPage",
    "CrawlInfo",
    "CrawlResult",
    "DiscoveryResult",
    "VersionInfo",
    "FindingType",
    "FindingTypesResult",
]
