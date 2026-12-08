"""Requests from the server to the URLs that clients give.

For example, jwks_uri or backchannel_logout_uri.
"""

import ipaddress
import socket
import time
from urllib.parse import urlsplit

import httpcore2
import httpx2
from authlib.common.security import is_secure_transport

#: Seconds for each network operation.
TIMEOUT = 5.0
#: Seconds for the whole response.
DEADLINE = 10.0
MAX_SIZE = 64 * 1024
HEADERS = {
    "User-Agent": "auth-server-playground",
    # A compressed body could expand far beyond MAX_SIZE in memory.
    "Accept-Encoding": "identity",
}


class OutboundError(Exception):
    """A request to a client URL failed. The message gives the reason."""


class PublicAddressBackend(httpcore2.SyncBackend):
    """Connect only to global addresses.

    The backend connects to the address it checked, not to the host name.
    So a DNS answer that changes between the check and the connection has
    no effect. TLS still uses the host name, which httpcore passes apart.
    """

    def connect_tcp(
        self, host, port, timeout=None, local_address=None, socket_options=None
    ):
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as error:
            raise httpcore2.ConnectError(str(error)) from error

        found = [info[4][0] for info in infos]
        for address in found:
            if not ipaddress.ip_address(address).is_global:
                raise OutboundError(f"address {address} is not public")

        if not found:
            raise httpcore2.ConnectError(f"no address found for {host}")

        error = None
        for address in found:
            try:
                return super().connect_tcp(
                    address, port, timeout, local_address, socket_options
                )
            except (httpcore2.ConnectError, httpcore2.ConnectTimeout) as exc:
                error = exc

        raise error


class PublicAddressTransport(httpx2.HTTPTransport):
    """An HTTP transport whose connections go through PublicAddressBackend."""

    def __init__(self):
        super().__init__()
        # httpx2 has no option for the network backend of its pool.
        self._pool = httpcore2.ConnectionPool(
            ssl_context=httpx2.create_ssl_context(),
            network_backend=PublicAddressBackend(),
        )


def make_transport(allow_private_addresses):
    if allow_private_addresses:
        return httpx2.HTTPTransport()

    return PublicAddressTransport()


def client(allow_private_addresses):
    return httpx2.Client(
        transport=make_transport(allow_private_addresses),
        timeout=TIMEOUT,
        headers=HEADERS,
    )


def is_web_url(url):
    try:
        parts = urlsplit(url)
    except ValueError:
        return False

    return parts.scheme in ("http", "https") and bool(parts.hostname)


def is_fetchable_url(url):
    """Tell if the server may fetch the URL.

    It must be https, with no loopback exception. AUTHLIB_INSECURE_TRANSPORT
    also allows http.
    """
    return is_web_url(url) and is_secure_transport(url, allow_loopback=False)


def fetch(url, *, allow_private_addresses=True):
    """Return the body of a GET request to the URL."""
    # The URL was checked when it was stored. AUTHLIB_INSECURE_TRANSPORT
    # may have been removed since.
    if not is_fetchable_url(url):
        raise OutboundError("only https URLs are fetched")

    deadline = time.monotonic() + DEADLINE
    body = bytearray()
    try:
        with (
            client(allow_private_addresses) as http,
            http.stream("GET", url) as response,
        ):
            if response.is_redirect:
                raise OutboundError(f"redirect refused (HTTP {response.status_code})")

            if not response.is_success:
                raise OutboundError(f"HTTP status {response.status_code}")

            for chunk in response.iter_raw():
                body.extend(chunk)
                if len(body) > MAX_SIZE:
                    raise OutboundError("response larger than 64 KiB")

                if time.monotonic() > deadline:
                    raise OutboundError("no full response in 10 seconds")
    except (httpx2.HTTPError, httpx2.InvalidURL, UnicodeError) as error:
        raise OutboundError(str(error) or type(error).__name__) from error

    return bytes(body)


def post_form(url, data, *, allow_private_addresses):
    """Post a form to the URL, and return the HTTP status of the answer.

    The answer body is not read.
    """
    if not is_fetchable_url(url):
        raise OutboundError("only https URLs are used")

    try:
        with (
            client(allow_private_addresses) as http,
            http.stream("POST", url, data=data) as response,
        ):
            if response.is_redirect:
                raise OutboundError(f"redirect refused (HTTP {response.status_code})")

            return response.status_code
    except (httpx2.HTTPError, httpx2.InvalidURL, UnicodeError) as error:
        raise OutboundError(str(error) or type(error).__name__) from error
