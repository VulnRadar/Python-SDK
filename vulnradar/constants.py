BASE_URL: str = "https://vulnradar.dev/api/v4"

# The same names the vulnradar command line tool reads.
API_KEY_ENV: str = "VULNRADAR_TOKEN"
BASE_URL_ENV: str = "VULNRADAR_API_BASE"

DEFAULT_TIMEOUT: float = 30.0
DEFAULT_RETRIES: int = 2
DEFAULT_RETRY_BACKOFF: float = 0.5
# A server asking for a longer wait than this is reported to the caller instead.
MAX_RETRY_WAIT: float = 30.0

# What a reply body may hold once unpacked, and how long it may take to arrive.
# The request timeout only limits the wait for each piece, so a server that
# sends a little at a time, or a huge body that packs small, needs these.
MAX_JSON_BYTES: int = 32 * 1024 * 1024
MAX_FILE_BYTES: int = 256 * 1024 * 1024
BODY_TIME_LIMIT: float = 300.0
# An error reply is only a short message, and it can be retried.
ERROR_BODY_TIME_LIMIT: int = 10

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
    # The bare active-probes does not start the ones from here on.
    "path-traversal",
    "sqli-boolean",
    "crlf-injection",
    "xss-parameter",
    "sqli-time",
    # These two write no finding, only answers for the server's API report.
    "api-methods",
    "graphql-depth",
)

# For the calls the server answers only when the work is done, which can take minutes.
SLOW_REQUEST_TIMEOUT: float = 330.0
