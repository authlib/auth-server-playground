"""Requests from the server to the URLs that clients give.

For example, jwks_uri or backchannel_logout_uri.
"""

import ipaddress
import os
import re
import socket
import ssl
import time
from collections.abc import Callable
from collections.abc import Iterable
from collections.abc import Set
from typing import Any
from typing import TypeVar
from urllib.parse import urlsplit

import httpcore2
import httpx2
from authlib.common.security import is_secure_transport

T = TypeVar("T")
#: An allowed host, with its port or None for every port.
HostPort = tuple[str, int | None]

#: Seconds for each network operation.
TIMEOUT = 5.0
#: Seconds for the whole request, from the connection to the last byte.
DEADLINE = 10.0
MAX_SIZE = 64 * 1024
#: An entry of OUTBOUND_ALLOWED_HOSTS: a host name, with an optional port.
#: Labels may hold "_", as Docker service names do.
ALLOWED_HOST = re.compile(
    r"(?P<host>[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*\.?)"
    r"(:(?P<port>[0-9]{1,5}))?"
)
#: The IPv6 prefixes whose last 32 bits hold an IPv4 address: the well-known
#: NAT64 prefix (RFC 6052 §2.1) and the deprecated IPv4-compatible addresses
#: (RFC 4291 §2.5.5.1). A gateway or a tunnel can reach the IPv4 address.
IPV4_EMBEDDING_PREFIXES = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("::/96"),
)
HEADERS = {
    "User-Agent": "auth-server-playground",
    # A compressed body could expand far beyond MAX_SIZE in memory.
    "Accept-Encoding": "identity",
}


class OutboundError(Exception):
    """A request to a client URL failed. The message gives the reason."""


def time_left(
    deadline: float,
    timeout: float | None,
    error: type[httpcore2.TimeoutException],
) -> float:
    """Return the timeout of an operation, cut to the time left before the deadline."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise error(f"request not finished in {DEADLINE:g} seconds")

    return left if timeout is None else min(timeout, left)


def before_deadline(
    deadline: float,
    error: type[httpcore2.TimeoutException],
    timeout: float | None,
    operation: Callable[..., T],
    *args: Any,
) -> T:
    """Run a network operation that must end before the deadline."""
    try:
        return operation(*args, time_left(deadline, timeout, error))
    except error:
        # The cut timeout of the last operation gives a plain "timed out".
        if time.monotonic() < deadline:
            raise

        raise error(f"request not finished in {DEADLINE:g} seconds") from None


class DeadlineStream(httpcore2.NetworkStream):
    """A network stream whose operations stop at a deadline."""

    def __init__(self, stream: httpcore2.NetworkStream, deadline: float) -> None:
        self.stream = stream
        self.deadline = deadline

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return before_deadline(
            self.deadline, httpcore2.ReadTimeout, timeout, self.stream.read, max_bytes
        )

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        before_deadline(
            self.deadline, httpcore2.WriteTimeout, timeout, self.stream.write, buffer
        )

    def close(self) -> None:
        self.stream.close()

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore2.NetworkStream:
        stream = before_deadline(
            self.deadline,
            httpcore2.ConnectTimeout,
            timeout,
            self.stream.start_tls,
            ssl_context,
            server_hostname,
        )
        return DeadlineStream(stream, self.deadline)

    def get_extra_info(self, info: str) -> Any:
        return self.stream.get_extra_info(info)


class DeadlineBackend(httpcore2.SyncBackend):
    """Stop the connections of one request at a deadline.

    httpx2 only has a timeout for each operation. A server that answers one
    byte at a time would keep the request open without end.
    """

    def __init__(self) -> None:
        self.deadline = time.monotonic() + DEADLINE

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore2.SOCKET_OPTION] | None = None,
    ) -> httpcore2.NetworkStream:
        connect = super().connect_tcp
        stream = before_deadline(
            self.deadline,
            httpcore2.ConnectTimeout,
            timeout,
            lambda timeout: connect(host, port, timeout, local_address, socket_options),
        )
        return DeadlineStream(stream, self.deadline)


def allowed_host(entry: str) -> HostPort:
    """Return the (host, port) pair of an OUTBOUND_ALLOWED_HOSTS entry.

    The port is None for an entry without port. Raise ValueError for an entry
    that is not host or host:port.
    """
    match = ALLOWED_HOST.fullmatch(entry)
    port = int(match["port"]) if match and match["port"] else None
    if not match or port == 0 or (port or 0) > 65535 or is_ip_address(match["host"]):
        raise ValueError(
            f"OUTBOUND_ALLOWED_HOSTS: {entry!r} is not a host name or host:port. "
            "IP addresses are refused. Write an IDN in its ASCII form."
        )

    return match["host"].rstrip("."), port


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False

    return True


def is_public(address: str) -> bool:
    """Tell whether the address, and the IPv4 address it holds, are global."""
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and any(
        ip in prefix for prefix in IPV4_EMBEDDING_PREFIXES
    ):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF).is_global

    return ip.is_global


def allowed_hosts() -> set[HostPort]:
    """Return the (host, port) pairs of OUTBOUND_ALLOWED_HOSTS, in lower case.

    A None port allows every port of the host.
    """
    value = os.environ.get("OUTBOUND_ALLOWED_HOSTS", "")
    entries = (entry.strip().lower() for entry in value.split(","))
    return {allowed_host(entry) for entry in entries if entry}


class PublicAddressBackend(DeadlineBackend):
    """Connect only to global addresses, except for the allowed host names.

    The backend connects to the address it checked, not to the host name.
    So a DNS answer that changes between the check and the connection has
    no effect. TLS still uses the host name, which httpcore passes apart.
    """

    def __init__(self, allowed_hosts: Set[HostPort] = frozenset()) -> None:
        super().__init__()
        self.allowed_hosts = allowed_hosts

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore2.SOCKET_OPTION] | None = None,
    ) -> httpcore2.NetworkStream:
        name = host.lower().rstrip(".")
        if {(name, None), (name, port)} & self.allowed_hosts:
            return super().connect_tcp(
                host, port, timeout, local_address, socket_options
            )

        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as error:
            raise httpcore2.ConnectError(str(error)) from error

        found = [str(info[4][0]) for info in infos]
        for address in found:
            if not is_public(address):
                raise OutboundError(f"address {address} is not public")

        if not found:
            raise httpcore2.ConnectError(f"no address found for {host}")

        errors: list[httpcore2.ConnectError | httpcore2.ConnectTimeout] = []
        for address in found:
            try:
                return super().connect_tcp(
                    address, port, timeout, local_address, socket_options
                )
            except (httpcore2.ConnectError, httpcore2.ConnectTimeout) as error:
                errors.append(error)

        raise errors[-1]


class BackendTransport(httpx2.HTTPTransport):
    """An HTTP transport whose connections go through the network backend."""

    def __init__(self, backend: httpcore2.NetworkBackend) -> None:
        ssl_context = httpx2.create_ssl_context()
        super().__init__(verify=ssl_context)
        # httpx2 has no option for the network backend of its pool.
        self._pool = httpcore2.ConnectionPool(
            ssl_context=ssl_context, network_backend=backend
        )


def make_transport(allow_private_addresses: bool) -> BackendTransport:
    """Return the transport of one request, with its own deadline."""
    if allow_private_addresses:
        return BackendTransport(DeadlineBackend())

    return BackendTransport(PublicAddressBackend(allowed_hosts()))


def client(allow_private_addresses: bool) -> httpx2.Client:
    return httpx2.Client(
        transport=make_transport(allow_private_addresses),
        timeout=TIMEOUT,
        headers=HEADERS,
    )


def is_web_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False

    return parts.scheme in ("http", "https") and bool(parts.hostname)


def is_fetchable_url(url: str) -> bool:
    """Tell if the server may fetch the URL.

    It must be https, with no loopback exception. AUTHLIB_INSECURE_TRANSPORT
    also allows http.
    """
    return is_web_url(url) and is_secure_transport(url, allow_loopback=False)


def fetch(url: str, *, allow_private_addresses: bool = True) -> bytes:
    """Return the body of a GET request to the URL."""
    # The URL was checked when it was stored. AUTHLIB_INSECURE_TRANSPORT
    # may have been removed since.
    if not is_fetchable_url(url):
        raise OutboundError("only https URLs are fetched")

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
    except (httpx2.HTTPError, httpx2.InvalidURL, UnicodeError) as error:
        raise OutboundError(str(error) or type(error).__name__) from error

    return bytes(body)


def post_form(url: str, data: dict[str, str], *, allow_private_addresses: bool) -> int:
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
