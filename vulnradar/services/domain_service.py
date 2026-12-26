from __future__ import annotations

import builtins

from ..http import HTTPClient
from ..models.domain import Domain, DomainCheck
from ..models.fields import required_list
from ..replies import read_reply
from ..utils.scan_id import number_segment


class DomainService:
    """Domains you prove are yours. Needs a server on 4.1 or newer."""

    def __init__(self, http: HTTPClient) -> None:
        self._http = http

    def list(self) -> builtins.list[Domain]:
        """Your domains and those your teams share with you, newest first.

        The key needs the ``domain:read`` permission.
        """
        return read_reply(
            lambda data: [Domain.from_dict(item) for item in required_list(data, "domains")],
            self._http.get("/domains"),
        )

    def add(self, domain: str) -> Domain:
        """Add a domain, or return it if you have it already.

        Publish its ``record_value`` as a TXT record at ``record_name``, then call
        verify(). Both need the ``domain:write`` permission.

        Args:
            domain: A domain, which covers its subdomains, or a single subdomain.
        """
        return read_reply(Domain.from_dict, self._http.post("/domains", {"domain": domain}))

    def verify(self, domain_id: int) -> DomainCheck:
        """Look for a domain's TXT record now.

        A missing record is not an error: read ``verified``. It also ends the
        verification of a domain that was verified before.

        Raises:
            ServerError: If DNS did not answer. Nothing has changed then.
        """
        reply = self._http.post(f"/domains/{number_segment(domain_id)}/verify", {})
        return read_reply(DomainCheck.from_dict, reply)
