from __future__ import annotations

import builtins
from collections.abc import Sequence
from typing import Any, Literal, TypedDict, Unpack

from ..enums import Severity
from ..http import HTTPClient
from ..models.fields import required_list
from ..models.webhook import Webhook, WebhookDelivery
from ..replies import read_reply, require
from ..utils.scan_id import number_segment


class WebhookOptions(TypedDict, total=False):
    """Optional settings of a webhook. An update leaves alone what is left out."""

    name: str
    """``Default`` if left out. The server cuts one longer than 100 characters."""
    type: Literal["auto", "discord", "slack", "teams", "generic"]
    """The shape of what is sent. ``auto``, the default, reads it from the ``url`` given
    in the same call. All but ``generic`` need a plan with chat alerts."""
    events: Sequence[Literal["scan.completed", "scan.regressed"]]
    """What to send. If left out, chat services get only ``scan.regressed`` and any
    other address gets both. ``scan.regressed`` is sent only for new critical or high
    findings, and needs a plan with regression alerts: without one the server accepts it
    and sends nothing."""
    min_severity: Severity | Literal["critical", "high", "medium", "low", "info"] | None
    """Send only scans with a finding this severe or worse. None sends every scan. For
    ``scan.regressed`` only the new findings count."""


_FIELD_NAMES = {
    "name": "name",
    "type": "type",
    "events": "events",
    "min_severity": "minSeverity",
}


class WebhookService:
    """Addresses that are told about finished scans. Needs a server on 4.2 or newer.

    To check a delivery that reached you, see verify_webhook().
    """

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def list(self) -> builtins.list[Webhook]:
        """Your webhooks and those your teams share with you, newest first.

        The key needs the ``webhook:read`` permission.
        """
        return read_reply(
            lambda data: [Webhook.from_dict(item) for item in required_list(data, "webhooks")],
            self._http.get("/webhooks"),
        )

    def create(self, url: str, **options: Unpack[WebhookOptions]) -> Webhook:
        """Make a webhook. The account gets an email about it.

        Keep the ``secret`` of the result: it signs the deliveries and is never shown
        again. A lost one can only be replaced on the website. If the rest of the reply
        cannot be read, the ``body`` of the UnexpectedResponseError still holds it.

        The key needs the ``webhook:write`` and ``scan:read`` permissions.

        Args:
            url: The full address, which must be public and start with ``https://``.
            **options: See WebhookOptions.
        """
        # The address can hold a password, so it is left to the server to judge: an
        # InvalidURLError would repeat it.
        reply = self._http.post("/webhooks", {"url": url, **_payload(options)})
        return read_reply(Webhook.from_dict, read_reply(require("secret", str), reply))

    def update(
        self,
        webhook_id: int,
        *,
        active: bool | None = None,
        url: str | None = None,
        **options: Unpack[WebhookOptions],
    ) -> Webhook:
        """Change a webhook. Anything left out stays as it is.

        ``min_severity=None`` is a change: it sends every scan again. The key needs the
        ``webhook:write`` permission, and ``scan:read`` too for a new address.

        Args:
            webhook_id: The id of the webhook.
            active: False pauses it. True resumes it and forgets its failures.
            url: Another address. It also sets ``type`` again, unless you give one.
            **options: See WebhookOptions.
        """
        changes = _payload(options)
        if url is None and options.get("type") == "auto":
            # The server would leave the type as it is without a word.
            raise ValueError("type can only be auto together with a url.")
        if active is not None:
            changes["active"] = active
        if url is not None:
            changes["url"] = url
        if not changes:
            raise ValueError("Nothing to change: give active, url or an option.")
        return read_reply(Webhook.from_dict, self._http.patch(_webhook_path(webhook_id), changes))

    def delete(self, webhook_id: int) -> None:
        """Delete a webhook and its list of deliveries.

        The key needs the ``webhook:write`` permission.
        """
        read_reply(require("message", str), self._http.delete(_webhook_path(webhook_id)))

    def deliveries(self, webhook_id: int) -> builtins.list[WebhookDelivery]:
        """The last 50 attempts to send something to a webhook, newest first.

        The key needs the ``webhook:read`` permission.
        """
        return read_reply(
            lambda data: [
                WebhookDelivery.from_dict(item) for item in required_list(data, "deliveries")
            ],
            self._http.get(f"{_webhook_path(webhook_id)}/deliveries"),
        )


def _webhook_path(webhook_id: int) -> str:
    return f"/webhooks/{number_segment(webhook_id)}"


def _payload(options: WebhookOptions) -> dict[str, Any]:
    payload: dict[str, Any] = {}
    for name, value in options.items():
        if name not in _FIELD_NAMES:
            raise TypeError(f"Unknown webhook option: {name}")
        if value is None and name != "min_severity":
            raise ValueError(f"{name} cannot be None. Leave it out instead.")
        payload[_FIELD_NAMES[name]] = value
    return payload
