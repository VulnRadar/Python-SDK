BASE_URL: str = "https://vulnradar.dev/api/v3"

# The same names the vulnradar command line tool reads.
API_KEY_ENV: str = "VULNRADAR_TOKEN"
BASE_URL_ENV: str = "VULNRADAR_API_BASE"

DEFAULT_TIMEOUT: float = 30.0
DEFAULT_RETRIES: int = 2
DEFAULT_RETRY_BACKOFF: float = 0.5
# A server asking for a longer wait than this is reported to the caller instead.
MAX_RETRY_WAIT: float = 30.0

# A minute past the longest the server lets a crawl run, to hear how it ended.
DEFAULT_WAIT_TIMEOUT: float = 960.0
DEFAULT_POLL_INTERVAL: float = 3.0
MAX_FAILED_POLLS: int = 5

ACTIVE_PROBES: tuple[str, ...] = (
    "xss",
    "sqli",
    "ssti",
    "command-injection",
    "open-redirect",
    "graphql",
    "cors",
    "http-methods",
    "x-forwarded-host",
)

# For the calls the server answers only when the work is done, which can take minutes.
SLOW_REQUEST_TIMEOUT: float = 330.0
