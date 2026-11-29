"""Turning reply bodies into models without ever inventing a result."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from .exceptions import UnexpectedResponseError

T = TypeVar("T")


def read_reply(model: Callable[[dict[str, Any]], T], data: dict[str, Any]) -> T:
    """Build a model from a reply.

    Raises:
        UnexpectedResponseError: If the reply does not have the expected shape.
    """
    try:
        return model(data)
    except (AttributeError, KeyError, OverflowError, TypeError, ValueError) as error:
        raise UnexpectedResponseError(
            f"The server's reply could not be read ({type(error).__name__}).", body=data
        ) from error


def require(key: str, kind: type) -> Callable[[dict[str, Any]], dict[str, Any]]:
    """A reader for replies used as they are, which must still hold their main field."""

    def check(data: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(data[key], kind):
            raise TypeError(key)
        return data

    return check
