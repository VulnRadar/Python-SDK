BASE_URL: str = "https://vulnradar.dev/api/v3"

# The same names the vulnradar command line tool reads.
API_KEY_ENV: str = "VULNRADAR_TOKEN"
BASE_URL_ENV: str = "VULNRADAR_API_BASE"

DEFAULT_TIMEOUT: float = 30.0
DEFAULT_RETRIES: int = 2
DEFAULT_RETRY_BACKOFF: float = 0.5
# A server asking for a longer wait than this is reported to the caller instead.
MAX_RETRY_WAIT: float = 30.0
