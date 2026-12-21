import contextlib
import socket
import threading
import time

import httpcore2
import httpx2
import pytest

from auth_server_playground import create_app
from auth_server_playground import outbound
from auth_server_playground.outbound import DeadlineBackend
from auth_server_playground.outbound import DeadlineStream
from auth_server_playground.outbound import OutboundError
from auth_server_playground.outbound import PublicAddressBackend
from auth_server_playground.outbound import fetch
from auth_server_playground.outbound import time_left

URL = "https://client.test/jwks.json"


def test_fetch_returns_the_body(outbound_urls):
    outbound_urls.responses[URL] = httpx2.Response(200, content=b'{"keys": []}')
    assert fetch(URL) == b'{"keys": []}'


def test_fetch_headers(monkeypatch):
    seen = []

    def handle(request):
        seen.append(request.headers)
        return httpx2.Response(200, stream=httpx2.ByteStream(b""))

    monkeypatch.setattr(
        outbound, "make_transport", lambda allow: httpx2.MockTransport(handle)
    )
    fetch(URL)
    assert seen[0]["User-Agent"] == "auth-server-playground"
    assert seen[0]["Accept-Encoding"] == "identity"


@pytest.mark.parametrize(
    "url",
    ["ftp://client.test/jwks.json", "file:///etc/passwd", "not a url", "http://[::1"],
)
def test_fetch_refuses_other_schemes(outbound_urls, url):
    with pytest.raises(OutboundError, match="only https"):
        fetch(url)

    assert outbound_urls.requested == []


def test_fetch_refuses_http_without_insecure_transport(outbound_urls, monkeypatch):
    monkeypatch.delenv("AUTHLIB_INSECURE_TRANSPORT", raising=False)
    with pytest.raises(OutboundError, match="only https"):
        fetch("http://client.test/jwks.json")

    assert outbound_urls.requested == []


def test_fetch_refuses_redirects(outbound_urls):
    outbound_urls.responses[URL] = httpx2.Response(
        302, headers={"Location": "http://10.0.0.1/"}
    )
    with pytest.raises(OutboundError, match="redirect"):
        fetch(URL)

    assert outbound_urls.requested == [URL]


def test_fetch_refuses_error_statuses(outbound_urls):
    with pytest.raises(OutboundError, match="HTTP status 404"):
        fetch(URL)


def test_fetch_accepts_64_kib(outbound_urls):
    outbound_urls.responses[URL] = httpx2.Response(200, content=b"a" * 65536)
    assert len(fetch(URL)) == 65536


def test_fetch_refuses_larger_bodies(outbound_urls):
    outbound_urls.responses[URL] = httpx2.Response(200, content=b"a" * 65537)
    with pytest.raises(OutboundError, match="64 KiB"):
        fetch(URL)


def test_fetch_wraps_transport_errors(monkeypatch):
    def handle(request):
        raise httpx2.ConnectError("connection refused")

    monkeypatch.setattr(
        outbound, "make_transport", lambda allow: httpx2.MockTransport(handle)
    )
    with pytest.raises(OutboundError, match="connection refused"):
        fetch(URL)


def test_post_form_returns_the_status(outbound_urls):
    outbound_urls.responses[URL] = httpx2.Response(204)
    assert outbound.post_form(URL, {"a": "b"}, allow_private_addresses=True) == 204
    assert outbound_urls.posted == [(URL, {"a": "b"})]


def test_post_form_returns_error_statuses(outbound_urls):
    outbound_urls.responses[URL] = httpx2.Response(400)
    assert outbound.post_form(URL, {}, allow_private_addresses=True) == 400


def test_post_form_refuses_redirects(outbound_urls):
    outbound_urls.responses[URL] = httpx2.Response(302, headers={"Location": "/x"})
    with pytest.raises(OutboundError, match="redirect refused"):
        outbound.post_form(URL, {}, allow_private_addresses=True)


def test_post_form_refuses_http_without_insecure_transport(outbound_urls, monkeypatch):
    monkeypatch.delenv("AUTHLIB_INSECURE_TRANSPORT", raising=False)
    with pytest.raises(OutboundError, match="only https"):
        outbound.post_form("http://client.test/x", {}, allow_private_addresses=True)

    assert outbound_urls.requested == []


def test_post_form_wraps_transport_errors(monkeypatch):
    def handle(request):
        raise httpx2.ConnectError("connection refused")

    monkeypatch.setattr(
        outbound, "make_transport", lambda allow: httpx2.MockTransport(handle)
    )
    with pytest.raises(OutboundError, match="connection refused"):
        outbound.post_form(URL, {}, allow_private_addresses=True)


def addresses(*values):
    return [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", (value, 443)) for value in values
    ]


@pytest.fixture
def connections(monkeypatch):
    """Record the hosts that the backend connects to, without connecting."""
    hosts = []

    def connect_tcp(self, host, port, *args, **kwargs):
        hosts.append(host)
        return "stream"

    monkeypatch.setattr(httpcore2.SyncBackend, "connect_tcp", connect_tcp)
    return hosts


def resolve_to(monkeypatch, *values):
    monkeypatch.setattr(
        outbound.socket, "getaddrinfo", lambda *args, **kwargs: addresses(*values)
    )


def test_backend_connects_to_the_checked_address(monkeypatch, connections):
    resolve_to(monkeypatch, "93.184.215.14")
    stream = PublicAddressBackend().connect_tcp("client.test", 443)
    assert stream.stream == "stream"
    assert connections == ["93.184.215.14"]


def test_backend_tries_the_next_address(monkeypatch):
    hosts = []

    def connect_tcp(self, host, port, *args, **kwargs):
        hosts.append(host)
        if host == "93.184.215.14":
            raise httpcore2.ConnectError("refused")

        return "stream"

    monkeypatch.setattr(httpcore2.SyncBackend, "connect_tcp", connect_tcp)
    resolve_to(monkeypatch, "93.184.215.14", "93.184.215.15")
    stream = PublicAddressBackend().connect_tcp("client.test", 443)
    assert stream.stream == "stream"
    assert hosts == ["93.184.215.14", "93.184.215.15"]


def test_backend_raises_the_last_error(monkeypatch):
    def connect_tcp(self, host, port, *args, **kwargs):
        raise httpcore2.ConnectError(f"refused by {host}")

    monkeypatch.setattr(httpcore2.SyncBackend, "connect_tcp", connect_tcp)
    resolve_to(monkeypatch, "93.184.215.14", "93.184.215.15")
    with pytest.raises(httpcore2.ConnectError, match="refused by 93.184.215.15"):
        PublicAddressBackend().connect_tcp("client.test", 443)


def test_backend_reports_an_empty_answer(monkeypatch, connections):
    resolve_to(monkeypatch)
    with pytest.raises(httpcore2.ConnectError, match="no address found"):
        PublicAddressBackend().connect_tcp("client.test", 443)

    assert connections == []


@pytest.mark.parametrize(
    "values",
    [
        ("10.0.0.3",),
        ("127.0.0.1",),
        ("169.254.169.254",),
        ("100.64.0.1",),
        ("::1",),
        ("fe80::1",),
        ("93.184.215.14", "192.168.1.1"),
        # NAT64 addresses of 169.254.169.254 and 10.0.0.3 (RFC 6052).
        ("64:ff9b::a9fe:a9fe",),
        ("64:ff9b::a00:3",),
        # IPv4-compatible address of 169.254.169.254 (RFC 4291 §2.5.5.1).
        ("::a9fe:a9fe",),
    ],
)
def test_backend_refuses_non_global_addresses(monkeypatch, connections, values):
    resolve_to(monkeypatch, *values)
    with pytest.raises(OutboundError, match="is not public"):
        PublicAddressBackend().connect_tcp("client.test", 443)

    assert connections == []


def test_backend_connects_to_a_nat64_address_of_a_public_address(
    monkeypatch, connections
):
    resolve_to(monkeypatch, "64:ff9b::5db8:d70e")
    PublicAddressBackend().connect_tcp("client.test", 443)
    assert connections == ["64:ff9b::5db8:d70e"]


def test_backend_connects_to_an_allowed_host(monkeypatch, connections):
    """An allowed host name skips the address check, on every port."""
    resolve_to(monkeypatch, "169.254.1.2")
    backend = PublicAddressBackend({("client.test", None)})
    assert backend.connect_tcp("Client.Test.", 8443).stream == "stream"
    assert connections == ["Client.Test."]


def test_backend_connects_to_an_allowed_port(monkeypatch, connections):
    resolve_to(monkeypatch, "169.254.1.2")
    backend = PublicAddressBackend({("client.test", 443)})
    assert backend.connect_tcp("client.test", 443).stream == "stream"
    with pytest.raises(OutboundError, match="is not public"):
        backend.connect_tcp("client.test", 8443)

    assert connections == ["client.test"]


def test_backend_still_checks_the_other_hosts(monkeypatch, connections):
    resolve_to(monkeypatch, "169.254.1.2")
    with pytest.raises(OutboundError, match="is not public"):
        PublicAddressBackend({("client.test", None)}).connect_tcp("other.test", 443)

    assert connections == []


def test_allowed_hosts_from_the_environment(monkeypatch):
    monkeypatch.setenv(
        "OUTBOUND_ALLOWED_HOSTS",
        " Client.Test, ,other.test.:8443,xn--bcher-kva.test,my_client",
    )
    assert outbound.allowed_hosts() == {
        ("client.test", None),
        ("other.test", 8443),
        ("xn--bcher-kva.test", None),
        ("my_client", None),
    }


def test_no_allowed_host_by_default(monkeypatch):
    monkeypatch.delenv("OUTBOUND_ALLOWED_HOSTS", raising=False)
    assert outbound.allowed_hosts() == set()


@pytest.mark.parametrize(
    "entry",
    [
        "https://client.test",
        "client.test/path",
        "*.client.test",
        "[::1]",
        "client.test:0",
        "client.test:65536",
        "client.test:",
        "-client.test",
        "bücher.test",
        "127.0.0.1",
        "169.254.169.254:80",
    ],
)
def test_wrong_allowed_host(monkeypatch, entry):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", f"client.test,{entry}")
    with pytest.raises(ValueError, match="is not a host name or host:port"):
        outbound.allowed_hosts()


def test_wrong_allowed_host_stops_the_app(monkeypatch):
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "https://client.test")
    with pytest.raises(ValueError, match="OUTBOUND_ALLOWED_HOSTS"):
        create_app()


def test_allowed_host_end_to_end(monkeypatch):
    """A fetch connects to an allowed host by name, without the address check."""
    hosts = []

    def connect_tcp(self, host, port, *args, **kwargs):
        hosts.append((host, port))
        raise httpcore2.ConnectError("stop here")

    monkeypatch.setattr(httpcore2.SyncBackend, "connect_tcp", connect_tcp)
    monkeypatch.setenv("OUTBOUND_ALLOWED_HOSTS", "client.test:443")
    resolve_to(monkeypatch, "169.254.1.2")
    with pytest.raises(OutboundError, match="stop here"):
        fetch("https://client.test/jwks", allow_private_addresses=False)

    assert hosts == [("client.test", 443)]


def test_backend_reports_resolution_errors(monkeypatch, connections):
    def fail(*args, **kwargs):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(outbound.socket, "getaddrinfo", fail)
    with pytest.raises(httpcore2.ConnectError, match="not known"):
        PublicAddressBackend().connect_tcp("client.test", 443)


def test_private_addresses_refused_end_to_end(monkeypatch):
    monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "1")
    # 127.0.0.1 resolves without network, and the check stops before connecting.
    with pytest.raises(OutboundError, match="127.0.0.1 is not public"):
        fetch("http://127.0.0.1:9/", allow_private_addresses=False)


def test_private_addresses_allowed_end_to_end(monkeypatch):
    monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "1")
    # Nothing listens on port 9 (discard). The error comes from the connection.
    with pytest.raises(OutboundError) as error:
        fetch("http://127.0.0.1:9/", allow_private_addresses=True)

    assert "not public" not in str(error.value)


LONG_LABEL_URL = "https://" + "a" * 64 + ".example/x"


@pytest.mark.parametrize("allow_private_addresses", [True, False])
def test_fetch_refuses_a_host_label_over_63_characters(allow_private_addresses):
    with pytest.raises(OutboundError):
        fetch(LONG_LABEL_URL, allow_private_addresses=allow_private_addresses)


@pytest.mark.parametrize("allow_private_addresses", [True, False])
def test_post_form_refuses_a_host_label_over_63_characters(allow_private_addresses):
    with pytest.raises(OutboundError):
        outbound.post_form(
            LONG_LABEL_URL, {}, allow_private_addresses=allow_private_addresses
        )


def test_time_left_cuts_the_timeout(monkeypatch):
    monkeypatch.setattr(outbound.time, "monotonic", lambda: 7.0)
    assert time_left(10.0, 5.0, httpcore2.ReadTimeout) == 3.0
    assert time_left(10.0, None, httpcore2.ReadTimeout) == 3.0
    assert time_left(20.0, 5.0, httpcore2.ReadTimeout) == 5.0


def test_time_left_stops_at_the_deadline(monkeypatch):
    monkeypatch.setattr(outbound.time, "monotonic", lambda: 10.0)
    with pytest.raises(httpcore2.ReadTimeout, match="10 seconds"):
        time_left(10.0, 5.0, httpcore2.ReadTimeout)


class RecordingStream(httpcore2.NetworkStream):
    """Record the timeouts that a stream gets."""

    def __init__(self):
        self.calls = []

    def read(self, max_bytes, timeout=None):
        self.calls.append(("read", timeout))
        return b"data"

    def write(self, buffer, timeout=None):
        self.calls.append(("write", timeout))

    def close(self):
        self.calls.append(("close", None))

    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        self.calls.append(("start_tls", timeout))
        return "tls stream"

    def get_extra_info(self, info):
        return f"info {info}"


def test_deadline_stream_cuts_each_timeout(monkeypatch):
    monkeypatch.setattr(outbound.time, "monotonic", lambda: 8.0)
    inner = RecordingStream()
    stream = DeadlineStream(inner, 10.0)
    assert stream.read(10, 5.0) == b"data"
    stream.write(b"x", 5.0)
    tls = stream.start_tls(None, "client.test", 5.0)
    stream.close()
    assert inner.calls == [
        ("read", 2.0),
        ("write", 2.0),
        ("start_tls", 2.0),
        ("close", None),
    ]
    assert isinstance(tls, DeadlineStream)
    assert tls.stream == "tls stream"
    assert tls.deadline == 10.0
    assert stream.get_extra_info("socket") == "info socket"


@pytest.mark.parametrize(
    ("operation", "error"),
    [
        (lambda stream: stream.read(10), httpcore2.ReadTimeout),
        (lambda stream: stream.write(b"x"), httpcore2.WriteTimeout),
        (lambda stream: stream.start_tls(None), httpcore2.ConnectTimeout),
    ],
)
def test_deadline_stream_stops_at_the_deadline(monkeypatch, operation, error):
    monkeypatch.setattr(outbound.time, "monotonic", lambda: 10.0)
    inner = RecordingStream()
    with pytest.raises(error):
        operation(DeadlineStream(inner, 10.0))

    assert inner.calls == []


class TimeoutStream(RecordingStream):
    def read(self, max_bytes, timeout=None):
        raise httpcore2.ReadTimeout("timed out")


@pytest.mark.parametrize(
    ("now", "message"),
    [(9.0, "timed out"), (10.0, "request not finished in 10 seconds")],
)
def test_timeout_at_the_deadline_gives_the_deadline_message(monkeypatch, now, message):
    times = iter([8.0, now])
    monkeypatch.setattr(outbound.time, "monotonic", lambda: next(times))
    with pytest.raises(httpcore2.ReadTimeout) as info:
        DeadlineStream(TimeoutStream(), 10.0).read(10)

    assert str(info.value) == message


def test_deadline_backend_wraps_its_streams(monkeypatch, connections):
    times = iter([0.0, 4.0])
    monkeypatch.setattr(outbound.time, "monotonic", lambda: next(times))
    stream = DeadlineBackend().connect_tcp("client.test", 443, timeout=5.0)
    assert isinstance(stream, DeadlineStream)
    assert stream.stream == "stream"
    assert stream.deadline == 10.0


def test_deadline_backend_stops_before_connecting(monkeypatch, connections):
    times = iter([0.0, 10.0, 10.0])
    monkeypatch.setattr(outbound.time, "monotonic", lambda: next(times))
    with pytest.raises(httpcore2.ConnectTimeout):
        DeadlineBackend().connect_tcp("client.test", 443)

    assert connections == []


@pytest.fixture
def slow_server():
    """Answer one byte every 50 ms, and return the URL of the server."""
    listener = socket.create_server(("127.0.0.1", 0))
    # accept() must not block the teardown when no request comes.
    listener.settimeout(5)
    stop = threading.Event()

    def serve():
        connection, _ = listener.accept()
        # Without the deadline, the request would end after 3 seconds.
        end = time.monotonic() + 3
        with connection, contextlib.suppress(OSError):
            connection.recv(65536)
            # The client closes the socket at the deadline.
            while not stop.wait(0.05) and time.monotonic() < end:
                connection.sendall(b"H")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{listener.getsockname()[1]}/"
    stop.set()
    listener.close()
    thread.join(5)


@pytest.mark.parametrize(
    "request_url",
    [
        lambda url: fetch(url, allow_private_addresses=True),
        lambda url: outbound.post_form(url, {}, allow_private_addresses=True),
    ],
    ids=["fetch", "post_form"],
)
def test_slow_answer_stops_at_the_deadline(monkeypatch, slow_server, request_url):
    monkeypatch.setenv("AUTHLIB_INSECURE_TRANSPORT", "1")
    monkeypatch.setattr(outbound, "DEADLINE", 0.5)
    start = time.monotonic()
    with pytest.raises(OutboundError, match="0.5 seconds"):
        request_url(slow_server)

    assert time.monotonic() - start < 2
