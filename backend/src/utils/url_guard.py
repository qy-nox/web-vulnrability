import asyncio
import ipaddress
import socket
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any, Protocol, cast
from urllib.parse import urlsplit

import dns.resolver
import httpcore
import httpx
from httpcore._backends.auto import AutoBackend
from httpcore._backends.base import AsyncNetworkStream


class TargetRejected(ValueError):
    """Raised when a URL is not safe to contact."""


class TargetOwnershipError(ValueError):
    """Raised when target control has not been verified."""


class CoreByteStream(Protocol):
    def __aiter__(self) -> AsyncIterator[bytes]: ...

    async def aclose(self) -> None: ...


@dataclass(frozen=True)
class ResolvedTarget:
    host: str
    port: int
    addresses: frozenset[str]


async def resolve_addresses(host: str, port: int) -> frozenset[str]:
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        loop = asyncio.get_running_loop()
        try:
            results = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise TargetRejected("Target hostname could not be resolved") from exc
        addresses = frozenset(result[4][0].split("%", maxsplit=1)[0] for result in results)
    else:
        addresses = frozenset({str(literal)})
    if not addresses:
        raise TargetRejected("Target hostname has no addresses")
    return addresses


def _is_allowed_ip(address: str, *, allow_loopback: bool) -> bool:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if allow_loopback and ip.is_loopback:
        return True
    return ip.is_global and not any(
        (
            ip.is_private,
            ip.is_loopback,
            ip.is_link_local,
            ip.is_multicast,
            ip.is_reserved,
            ip.is_unspecified,
        )
    )


async def validate_url(
    url: str,
    *,
    allowed_ports: set[int] | frozenset[int] = frozenset({80, 443}),
    allow_loopback: bool = False,
) -> ResolvedTarget:
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise TargetRejected("Only absolute HTTP and HTTPS target URLs are allowed")
    try:
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise TargetRejected("Target URL contains an invalid port") from exc
    if port not in allowed_ports:
        raise TargetRejected("Target port is not allowed")
    addresses = await resolve_addresses(parsed.hostname, port)
    if any(not _is_allowed_ip(address, allow_loopback=allow_loopback) for address in addresses):
        raise TargetRejected("Target resolves to a non-public network address")
    return ResolvedTarget(parsed.hostname, port, addresses)


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, *, allow_loopback: bool = False) -> None:
        self._backend = AutoBackend()
        self._approved: dict[tuple[str, int], frozenset[str]] = {}
        self._allow_loopback = allow_loopback

    def approve(self, target: ResolvedTarget) -> None:
        self._approved[(target.host, target.port)] = target.addresses

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> AsyncNetworkStream:
        approved = self._approved.get((host, port))
        if approved is None:
            raise OSError("No validated address is available for this connection")
        current = await resolve_addresses(host, port)
        if current != approved or any(
            not _is_allowed_ip(address, allow_loopback=self._allow_loopback) for address in current
        ):
            raise OSError("Target DNS changed between validation and connection")
        return await self._backend.connect_tcp(
            sorted(approved)[0],
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> AsyncNetworkStream:
        return await self._backend.connect_unix_socket(
            path,
            timeout=timeout,
            socket_options=socket_options,
        )

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class _HttpcoreResponseStream(httpx.AsyncByteStream):
    def __init__(self, stream: CoreByteStream) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class SafeHTTPTransport(httpx.AsyncBaseTransport):
    def __init__(self, *, allow_loopback: bool = False) -> None:
        self._backend = PinnedNetworkBackend(allow_loopback=allow_loopback)
        self._pool = httpcore.AsyncConnectionPool(network_backend=self._backend)

    def approve(self, target: ResolvedTarget) -> None:
        self._backend.approve(target)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        core_request = httpcore.Request(
            method=request.method,
            url=str(request.url).encode("ascii"),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        try:
            response = await self._pool.handle_async_request(core_request)
        except httpcore.NetworkError as exc:
            if exc.__cause__ is not None and "DNS changed" in str(exc.__cause__):
                raise TargetRejected(
                    "Target DNS changed between validation and connection"
                ) from exc
            raise httpx.TransportError("Upstream request failed", request=request) from exc
        return httpx.Response(
            status_code=response.status,
            headers=response.headers,
            stream=_HttpcoreResponseStream(cast(CoreByteStream, response.stream)),
            extensions=response.extensions,
            request=request,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


async def verify_target_ownership(
    url: str,
    token: str | None,
    *,
    allowed_ports: set[int],
    allow_unverified_local_targets: bool = False,
    timeout: float = 5.0,
) -> bool:
    parsed = urlsplit(url)
    local_dev = allow_unverified_local_targets and parsed.hostname in {
        "localhost",
        "127.0.0.1",
        "::1",
    }
    if token is None or not token.strip():
        if local_dev:
            await validate_url(url, allowed_ports=allowed_ports, allow_loopback=True)
            return True
        raise TargetOwnershipError("A target verification token is required")

    verification_url = f"{parsed.scheme}://{parsed.netloc}/.well-known/scanner-verify.txt"
    resolved = await validate_url(
        verification_url,
        allowed_ports=allowed_ports,
        allow_loopback=local_dev,
    )
    transport = SafeHTTPTransport(allow_loopback=local_dev)
    transport.approve(resolved)
    async with httpx.AsyncClient(
        transport=transport,
        timeout=timeout,
        follow_redirects=False,
        headers={"User-Agent": "AuthorizedPassiveScanner/1.0"},
    ) as client:
        try:
            async with client.stream("GET", verification_url) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    remaining = 4096 - len(body)
                    body.extend(chunk[:remaining])
                    if len(chunk) > remaining or len(body) >= 4096:
                        break
                status_code = response.status_code
        except httpx.HTTPError:
            status_code = 0
            body = bytearray()
    if status_code == 200 and body.decode(errors="replace").strip() == token.strip():
        return True

    hostname = parsed.hostname
    if hostname is None:
        raise TargetRejected("Target URL must include a hostname")
    records: list[str] = []
    try:
        records = await asyncio.to_thread(_resolve_txt_records, hostname, timeout)
    except (dns.exception.DNSException, OSError):
        pass
    expected = f"scanner-verify={token.strip()}"
    if any(expected in record for record in records):
        return True
    raise TargetOwnershipError("Target ownership could not be verified")


def _resolve_txt_records(hostname: str, timeout: float) -> list[str]:
    records = dns.resolver.resolve(hostname, "TXT", lifetime=timeout)
    return [record.to_text() for record in records]
