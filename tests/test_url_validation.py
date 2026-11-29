from __future__ import annotations

import pytest

from vulnradar import InvalidURLError
from vulnradar.utils import validate_url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com",
        "http://sub.example.co.uk/path?query=1",
        "https://192.0.2.10:8443/",
        "ssh://example.com",
        "mongodb://db.example.com:27017",
        "example.com",
        "example.com/?next=https://elsewhere.example",
        "example.com/path",
        "https://xn--bcher-kva.xn--p1ai",
        "http://my_host.example.com",
        "https://[2001:db8::1]/",
    ],
)
def test_web_addresses_are_accepted(url: str) -> None:
    assert validate_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "",
        "not a url",
        "https://",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "https://[oops",
        "https://exa mple.com",
        "https://example.com/a b",
        "https://" + "a" * 2048,
    ],
)
def test_other_input_is_rejected(url: str) -> None:
    with pytest.raises(InvalidURLError) as caught:
        validate_url(url)

    assert caught.value.url == url


@pytest.mark.parametrize("url", ["  https://example.com  ", "https://example.com/\n"])
def test_surrounding_blanks_are_trimmed(url: str) -> None:
    assert validate_url(url) == url.strip()
