"""Where the client sends requests and how it holds the key."""

from __future__ import annotations

import pytest

from tests.fake import FakeTransport
from vulnradar import VulnRadar

DEFAULT_URL = "https://vulnradar.dev/api/v4"


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VULNRADAR_TOKEN", raising=False)
    monkeypatch.delenv("VULNRADAR_API_BASE", raising=False)


def sent_to(sdk: VulnRadar, transport: FakeTransport) -> tuple[str, str]:
    sdk._http._session.mount("https://", transport)
    sdk._http._session.mount("http://", transport)
    transport.reply(body={"scans": []})
    sdk.history.list()
    request = transport.sent[-1]
    return str(request.url), request.headers["Authorization"]


def test_the_default_address_is_the_v4_api(transport: FakeTransport) -> None:
    url, _ = sent_to(VulnRadar(api_key="test-key"), transport)

    assert url == f"{DEFAULT_URL}/history"


def test_the_key_and_address_can_come_from_the_environment(
    transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VULNRADAR_TOKEN", "env-key")
    monkeypatch.setenv("VULNRADAR_API_BASE", "https://scanner.example.test/api/v4/")

    assert sent_to(VulnRadar(), transport) == (
        "https://scanner.example.test/api/v4/history",
        "Bearer env-key",
    )


def test_arguments_win_over_the_environment(
    transport: FakeTransport, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VULNRADAR_TOKEN", "env-key")
    monkeypatch.setenv("VULNRADAR_API_BASE", "https://scanner.example.test/api/v4")

    sdk = VulnRadar(api_key="given-key", base_url=DEFAULT_URL)

    assert sent_to(sdk, transport) == (f"{DEFAULT_URL}/history", "Bearer given-key")


def test_whitespace_around_the_key_is_dropped(transport: FakeTransport) -> None:
    _, authorization = sent_to(VulnRadar(api_key="  file-key\n"), transport)

    assert authorization == "Bearer file-key"


@pytest.mark.parametrize("key", [None, "", "   "])
def test_a_missing_key_is_refused(key: str | None) -> None:
    with pytest.raises(ValueError, match="VULNRADAR_TOKEN"):
        VulnRadar(api_key=key)


@pytest.mark.parametrize("key", ["sec ret", "sec\nret", "sec\tret", "sec\x00ret", "sécret"])
def test_a_malformed_key_is_refused_without_being_repeated(key: str) -> None:
    with pytest.raises(ValueError, match="API key") as caught:
        VulnRadar(api_key=key)

    assert "sec" not in str(caught.value).replace("secret key", "")
    assert key not in str(caught.value)


@pytest.mark.parametrize(
    "base_url",
    [
        "http://vulnradar.dev/api/v4",
        "http://192.0.2.10/api/v4",
        "http://localhost.example.test/api/v4",
        "ftp://vulnradar.dev/api/v4",
        "vulnradar.dev/api/v4",
        "https:///api/v4",
        "https://user:pass@vulnradar.dev/api/v4",
        "https://vulnradar.dev/api/v4?x=1",
        "https://vulnradar.dev/api/v4#part",
        "https://vulnradar.dev:port/api/v4",
        "https://vulnradar.dev",
        "https://vulnradar.dev/",
        "http://localhost:8080",
        "https://vulnradar.dev/api/v3",
        "https://vulnradar.dev/api/v3/",
        "",
    ],
)
def test_unsafe_or_broken_addresses_are_refused(base_url: str) -> None:
    with pytest.raises(ValueError, match="base_url"):
        VulnRadar(api_key="test-key", base_url=base_url)


@pytest.mark.parametrize(
    "base_url",
    [
        "http://localhost:3000/api/v4",
        "http://127.0.0.1:3000/api/v4",
        "http://[::1]:3000/api/v4",
    ],
)
def test_plain_http_is_allowed_to_this_computer_only(
    transport: FakeTransport, base_url: str
) -> None:
    url, _ = sent_to(VulnRadar(api_key="test-key", base_url=base_url), transport)

    assert url == f"{base_url}/history"


@pytest.mark.parametrize(
    ("base_url", "version_url"),
    [
        (
            "https://host.example.test/scanner/api/v4",
            "https://host.example.test/scanner/api/version",
        ),
        ("https://host.example.test/v4", "https://host.example.test/version"),
    ],
)
def test_the_version_address_stays_on_the_same_host(
    transport: FakeTransport, base_url: str, version_url: str
) -> None:
    sdk = VulnRadar(api_key="test-key", base_url=base_url)
    sdk._http._session.mount("https://", transport)
    transport.reply(body={"current": "4.0.0"})

    sdk.version()

    assert transport.sent[0].url == version_url


def test_the_plan_limits_of_an_older_server_come_from_its_v3_api(transport: FakeTransport) -> None:
    sdk = VulnRadar(api_key="test-key", base_url=DEFAULT_URL)
    sdk._http._session.mount("https://", transport)
    transport.reply(404, {"error": "Not here.", "code": "NOT_IN_V4", "requestId": "req-1"})
    transport.reply(body={"free": {"dailyScans": 20}})

    sdk.metadata.plan_limits()

    assert transport.sent[1].url == "https://vulnradar.dev/api/v3/billing/plan-limits"
    assert transport.sent[1].headers["Authorization"] == "Bearer test-key"


@pytest.mark.parametrize(
    ("base_url", "through_proxy"),
    [
        ("http://localhost:8080/api/v4", False),
        ("http://127.0.0.1:8080/api/v4", False),
        ("https://vulnradar.dev/api/v4", True),
    ],
)
def test_a_proxy_never_sees_an_unencrypted_request(
    transport: FakeTransport,
    monkeypatch: pytest.MonkeyPatch,
    base_url: str,
    through_proxy: bool,
) -> None:
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://proxy.example.test:3128")

    sent_to(VulnRadar(api_key="test-key", base_url=base_url), transport)

    assert bool(transport.proxies_used[-1]) is through_proxy


@pytest.mark.parametrize(("option", "value"), [("retries", -1), ("timeout", 0), ("timeout", -2.5)])
def test_impossible_settings_are_refused(option: str, value: float) -> None:
    with pytest.raises(ValueError, match=option):
        VulnRadar(api_key="test-key", **{option: value})  # type: ignore[arg-type]


def test_the_key_does_not_appear_when_objects_are_printed() -> None:
    sdk = VulnRadar(api_key="do-not-print")

    shown = " ".join(repr(item) for item in (sdk, sdk._config, sdk._http, sdk._http._session.auth))

    assert "do-not-print" not in shown
