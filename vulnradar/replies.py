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


def read_scan_reply(model: Callable[[dict[str, Any]], T], data: dict[str, Any]) -> T:
    """Like read_reply, but explain a scan the server has only started.

    Raises:
        UnexpectedResponseError: If the reply is not a finished scan.
    """
    if "scanId" in data and "findings" not in data and "crawl" not in data:
        raise UnexpectedResponseError(
            f"The server started scan {data['scanId']} and is running it in the "
            "background. This version of the SDK cannot follow background scans yet; "
            "the result will appear in your scan history.",
            body=data,
        )
    return read_reply(model, data)
