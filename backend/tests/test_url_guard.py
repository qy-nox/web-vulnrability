import asyncio

import httpx
import pytest
from src.core.advanced_scanner import ScanContext
from src.utils import url_guard
from src.utils.url_guard import (
    PinnedNetworkBackend,
    ResolvedTarget,
    SafeHTTPTransport,
    TargetRejected,
    validate_url,
    verify_target_ownership,
)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
    ],
)
def test_url_guard_rejects_non_public_addresses(address: str) -> None:
    with pytest.raises(TargetRejected):
        asyncio.run(validate_url(f"http://[{address}]" if ":" in address else f"http://{address}"))


def test_url_guard_rejects_unsupported_scheme_and_port() -> None:
    with pytest.raises(TargetRejected):
        asyncio.run(validate_url("file:///etc/passwd"))
    with pytest.raises(TargetRejected):
        asyncio.run(validate_url("http://example.test:8080"))


def test_connect_time_dns_rebinding_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    backend = PinnedNetworkBackend()
    backend.approve(ResolvedTarget("target.example", 80, frozenset({"93.184.216.34"})))

    async def resolve_private(_host: str, _port: int) -> frozenset[str]:
        return frozenset({"169.254.169.254"})

    monkeypatch.setattr(url_guard, "resolve_addresses", resolve_private)
    with pytest.raises(OSError, match="DNS changed"):
        asyncio.run(backend.connect_tcp("target.example", 80))


def test_each_redirect_target_is_resolved_before_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[str] = []
    requests: list[str] = []

    async def resolve_hostname(host: str, _port: int) -> frozenset[str]:
        calls.append(host)
        if host == "public.example":
            return frozenset({"93.184.216.34"})
        return frozenset({"169.254.169.254"})

    monkeypatch.setattr(url_guard, "resolve_addresses", resolve_hostname)

    async def verify_redirect() -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(str(request.url))
            return httpx.Response(
                302,
                headers={"location": "http://metadata.internal/"},
                request=request,
            )

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
        ) as client:
            context = ScanContext(
                target="http://public.example/",
                client=client,
                max_response_bytes=1024,
                allowed_ports={80, 443},
                allow_loopback=False,
                safe_transport=None,
                guard_targets=True,
                approved_addresses={},
            )
            response = await context.get("http://public.example/")
            assert response.status_code == 302
            with pytest.raises(TargetRejected):
                await context.get("http://metadata.internal/")

    asyncio.run(verify_redirect())
    assert calls == ["public.example", "metadata.internal"]
    assert requests == ["http://public.example/"]


def test_ownership_requires_token_unless_local_dev_override() -> None:
    with pytest.raises(ValueError, match="verification token"):
        asyncio.run(
            verify_target_ownership(
                "https://example.com",
                None,
                allowed_ports={80, 443},
            )
        )
    assert asyncio.run(
        verify_target_ownership(
            "http://localhost",
            None,
            allowed_ports={80, 443},
            allow_unverified_local_targets=True,
        )
    )


def test_safe_transport_connects_only_to_prevalidated_loopback() -> None:
    async def verify_transport() -> None:
        async def handle_connection(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        server = await asyncio.start_server(handle_connection, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        url = f"http://127.0.0.1:{port}/"
        resolved = await validate_url(
            url,
            allowed_ports={port},
            allow_loopback=True,
        )
        transport = SafeHTTPTransport(allow_loopback=True)
        transport.approve(resolved)
        async with httpx.AsyncClient(transport=transport, timeout=1) as client:
            response = await client.get(url)
        assert response.status_code == 200
        assert response.text == "ok"
        assert await verify_target_ownership(
            url,
            "ok",
            allowed_ports={port},
            allow_unverified_local_targets=True,
        )
        server.close()
        await server.wait_closed()

    asyncio.run(verify_transport())
