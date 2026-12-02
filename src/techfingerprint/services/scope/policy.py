"""Explicit origin boundaries and ordinary same-host HTTP to HTTPS upgrade.

URL normalization helpers live in ``techfingerprint.shared.urls`` and
``ServiceEndpoint`` in ``techfingerprint.shared.models``; both are
re-exported here for compatibility with existing importers.
"""
from dataclasses import dataclass
from ipaddress import ip_address
from techfingerprint.shared.models import AssetRecord, ServiceEndpoint
from techfingerprint.shared.urls import SCHEMES, normalize_url, origin, public_url

class ScopeManager:

    def __init__(self, endpoint):
        self.origin = origin(endpoint.url)

    def allows_dependency(self, url):
        """Only explicitly linked static files on descendants of the selected DNS host.

        This is not permission to navigate the dependency host. The caller must
        additionally validate reference type and use a separate origin session.
        """
        try:
            scheme, host, port = origin(url)
            primary_scheme, primary_host, _ = self.origin
            try:
                ip_address(primary_host)
                return False
            except ValueError:
                pass
            return (scheme in ('http', 'https') and port == SCHEMES[scheme]
                    and (primary_scheme != 'https' or scheme == 'https')
                    and host.endswith('.' + primary_host))
        except (ValueError, TypeError):
            return False

    def allows_websocket(self, url):
        try:
            scheme, host, port = origin(url)
            mapped = {'ws': 'http', 'wss': 'https'}.get(scheme)
            return mapped is not None and (mapped, host, port) == self.origin
        except (ValueError, TypeError):
            return False

    def allows(self, url):
        try:
            target = origin(url)
            # Standard HTTP -> HTTPS upgrade on the same host, not arbitrary ports.
            return target == self.origin or (
                self.origin[0] == 'http' and self.origin[2] == 80
                and target == ('https', self.origin[1], 443))
        except (ValueError, TypeError):
            return False
