from importlib.metadata import PackageNotFoundError, version

from .client import VulnRadar
from .enums import Severity
from .exceptions import (
    AuthenticationError,
    BadRequestError,
    ForbiddenError,
    InvalidURLError,
    NotFoundError,
    RateLimitError,
    ServerError,
    UnprocessableEntityError,
    VulnRadarError,
)
from .models import (
    CrawlInfo,
    CrawlPage,
    CrawlResult,
    DeleteScanResult,
    DiscoveryResult,
    Finding,
    FindingType,
    FindingTypesResult,
    HistoryList,
    HistoryScan,
    ScanResult,
    Summary,
    VersionInfo,
)

try:
    __version__ = version("vulnradar")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "unknown"
del version

__all__ = [
    "AuthenticationError",
    "BadRequestError",
    "CrawlInfo",
    "CrawlPage",
    "CrawlResult",
    "DeleteScanResult",
    "DiscoveryResult",
    "Finding",
    "FindingType",
    "FindingTypesResult",
    "ForbiddenError",
    "HistoryList",
    "HistoryScan",
    "InvalidURLError",
    "NotFoundError",
    "RateLimitError",
    "ScanResult",
    "ServerError",
    "Severity",
    "Summary",
    "UnprocessableEntityError",
    "VersionInfo",
    "VulnRadar",
    "VulnRadarError",
]
