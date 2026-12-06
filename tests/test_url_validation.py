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


@pytest.mark.parametrize(
    "url",
    [
        "https://admin:pw@site.example",
        "admin:pw@site.example",
        "ssh://git@site.example",
        "https://token@site.example/",
        "https://:pw@site.example",
    ],
)
def test_a_password_in_the_address_is_refused_and_not_repeated(url: str) -> None:
    with pytest.raises(InvalidURLError, match="authenticated") as caught:
        validate_url(url)

    assert "pw" not in f"{caught.value} {caught.value.url}".replace("site", "")
    assert "admin" not in f"{caught.value} {caught.value.url}"
    assert "git@" not in f"{caught.value} {caught.value.url}"


def test_a_password_is_not_repeated_when_the_address_is_wrong_in_another_way() -> None:
    with pytest.raises(InvalidURLError) as caught:
        validate_url("https://admin:s3cret@site.example:notaport/")

    assert "s3cret" not in f"{caught.value} {caught.value.url}"
    assert "site.example" in caught.value.url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/@user",
        "example.com/?email=a@b.example",
        "https://example.com/#a@b",
        "https://example.com:8443/a@b",
    ],
)
def test_an_at_sign_after_the_host_is_fine(url: str) -> None:
    assert validate_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "  https://admin:SECRET@site.example",
        "\thttps://admin:SECRET@site.example",
        "https://admin:SEC/RET@site.example",
        "https://admin:SEC?RET@site.example",
        "https://admin:SEC#RET@site.example",
        "https://admin:SEC RET@site.example",
        "https://admin:SECRET\uff20site.example",
        "https://admin:SE@CRET@site.example:notaport",
    ],
)
def test_a_password_of_any_shape_is_left_out_of_the_error(url: str) -> None:
    with pytest.raises(InvalidURLError) as caught:
        validate_url(url)

    shown = f"{caught.value} {caught.value.url}"
    assert "SECRET" not in shown
    assert "SEC" not in shown.replace("SECURE", "")
    assert "RET" not in shown
    assert "admin" not in shown
