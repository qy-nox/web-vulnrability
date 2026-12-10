import asyncio
import copy
import socket
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any, Protocol
from urllib.parse import urljoin, urlsplit

import httpx

from src.core.cvss_calculator import CVSSCalculator
from src.core.risk_scoring import score_findings
from src.utils.config import CONFIG
from src.utils.url_guard import (
    SafeHTTPTransport,
    validate_url,
)


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    severity: str
    cwe: str
    remediation: str
    confidence: str
    family: str
    cvss_vector: str
    evidence: dict[str, str | int]


@dataclass
class ScanContext:
    target: str
    client: httpx.AsyncClient
    max_response_bytes: int
    allowed_ports: set[int]
    allow_loopback: bool
    safe_transport: SafeHTTPTransport | None
    guard_targets: bool
    approved_addresses: dict[tuple[str, int], frozenset[str]]
    root_response: httpx.Response | None = None

    async def get(self, url: str) -> httpx.Response:
        if self.guard_targets:
            resolved = await validate_url(
                url,
                allowed_ports=self.allowed_ports,
                allow_loopback=self.allow_loopback,
            )
            self.approved_addresses[(resolved.host, resolved.port)] = resolved.addresses
            if self.safe_transport is not None:
                self.safe_transport.approve(resolved)
        async with self.client.stream("GET", url, follow_redirects=False) as response:
            data = bytearray()
            async for chunk in response.aiter_bytes():
                remaining = self.max_response_bytes - len(data)
                data.extend(chunk[:remaining])
                if len(chunk) > remaining or len(data) >= self.max_response_bytes:
                    break
            return httpx.Response(
                status_code=response.status_code,
                headers=response.headers,
                content=bytes(data),
                request=response.request,
            )


class Check(Protocol):
    @property
    def id(self) -> str: ...

    @property
    def title(self) -> str: ...

    @property
    def severity(self) -> str: ...

    @property
    def cwe(self) -> str: ...

    @property
    def remediation(self) -> str: ...

    @property
    def family(self) -> str: ...

    @property
    def cvss_vector(self) -> str: ...

    async def run(self, context: ScanContext) -> list[Finding]: ...


def _same_origin(first_url: str, second_url: str) -> bool:
    def origin(url: str) -> tuple[str, str, int] | None:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        if scheme not in {"http", "https"} or hostname is None:
            return None
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            return None
        return scheme, hostname.lower(), port

    first_origin = origin(first_url)
    return first_origin is not None and first_origin == origin(second_url)


@dataclass(frozen=True)
class PassiveCheck:
    id: str
    title: str
    severity: str
    cwe: str
    remediation: str
    family: str
    kind: str
    cvss_vector: str
    value: str = ""

    async def run(self, context: ScanContext) -> list[Finding]:
        if self.kind == "tls":
            return await self._check_tls(context)
        if self.kind == "exposed_path":
            return await self._check_exposed_path(context)
        response = await self._root_response(context)
        if response is None:
            return []
        if self.kind == "header":
            return self._check_header(context, response)
        if self.kind == "cookie":
            return self._check_cookie(context, response)
        if self.kind == "cors":
            return self._check_cors(context, response)
        if self.kind == "banner":
            return self._check_banner(context, response)
        return []

    async def _root_response(self, context: ScanContext) -> httpx.Response | None:
        if context.root_response is None:
            try:
                context.root_response = await context.get(context.target)
            except httpx.HTTPError:
                return None
        return context.root_response

    def _finding(
        self,
        context: ScanContext,
        response: httpx.Response,
        observed: str,
        *,
        confidence: str = "high",
        url: str | None = None,
        response_status: str | int | None = None,
    ) -> Finding:
        return Finding(
            check_id=self.id,
            title=self.title,
            severity=self.severity,
            cwe=self.cwe,
            remediation=self.remediation,
            confidence=confidence,
            family=self.family,
            cvss_vector=self.cvss_vector,
            evidence={
                "url": url or str(response.url),
                "response_status": response_status
                if response_status is not None
                else response.status_code,
                "observed": observed[:500],
            },
        )

    def _check_header(self, context: ScanContext, response: httpx.Response) -> list[Finding]:
        observed = response.headers.get(self.value)
        if observed:
            return []
        return [self._finding(context, response, f"{self.value} header is absent")]

    def _check_cookie(self, context: ScanContext, response: httpx.Response) -> list[Finding]:
        cookies = response.headers.get_list("set-cookie")
        if not cookies:
            return []
        missing = [
            cookie
            for cookie in cookies
            if self.value.lower()
            not in {
                attribute.partition("=")[0].strip().lower() for attribute in cookie.split(";")[1:]
            }
        ]
        if not missing:
            return []
        return [
            self._finding(
                context,
                response,
                f"Set-Cookie missing {self.value}: {'; '.join(missing)}",
            )
        ]

    def _check_cors(self, context: ScanContext, response: httpx.Response) -> list[Finding]:
        origin = response.headers.get("access-control-allow-origin", "")
        credentials = response.headers.get("access-control-allow-credentials", "").lower() == "true"
        request_origin = response.request.headers.get("origin", "")
        if origin == "*" and credentials:
            return [
                self._finding(context, response, "Access-Control-Allow-Origin: * with credentials")
            ]
        if request_origin and origin == request_origin and origin not in {"null", ""}:
            return [
                self._finding(context, response, f"Origin reflected: {origin}", confidence="medium")
            ]
        return []

    def _check_banner(self, context: ScanContext, response: httpx.Response) -> list[Finding]:
        values = [
            f"{name}: {response.headers[name]}"
            for name in ("server", "x-powered-by")
            if response.headers.get(name)
        ]
        if not values:
            return []
        return [self._finding(context, response, "; ".join(values), confidence="medium")]

    async def _check_exposed_path(self, context: ScanContext) -> list[Finding]:
        url = urljoin(context.target.rstrip("/") + "/", self.value.lstrip("/"))
        try:
            response = await context.get(url)
        except httpx.HTTPError:
            return []
        body = response.text[:2000]
        if response.status_code != 200:
            return []
        if self.value.endswith("robots.txt"):
            sensitive = any(token in body.lower() for token in ("admin", "backup", ".env", ".git"))
            if not sensitive:
                return []
        elif not body.strip():
            return []
        return [
            self._finding(
                context,
                response,
                f"GET returned content: {body[:300]!r}",
                url=url,
            )
        ]

    async def _check_tls(self, context: ScanContext) -> list[Finding]:
        parsed = urlsplit(context.target)
        if parsed.scheme != "https":
            return []
        host = parsed.hostname
        if host is None:
            return []
        port = parsed.port or 443
        try:
            approved = context.approved_addresses.get((host, port))
            protocol, expires, cert_error = await asyncio.to_thread(
                _inspect_tls,
                host,
                port,
                sorted(approved)[0] if approved else host,
            )
        except (OSError, ssl.SSLError, ValueError):
            return []
        issues: list[str] = []
        if protocol in {"TLSv1", "TLSv1.1", "SSLv3"}:
            issues.append(f"deprecated protocol negotiated: {protocol}")
        if expires is not None and expires <= datetime.now(timezone.utc):
            issues.append(f"certificate expired: {expires.isoformat()}")
        if cert_error:
            issues.append(f"certificate validation failed: {cert_error}")
        if not issues:
            return []
        response = httpx.Response(
            status_code=(
                context.root_response.status_code if context.root_response is not None else 0
            ),
            request=httpx.Request("GET", context.target),
        )
        return [
            self._finding(
                context,
                response,
                "; ".join(issues),
                confidence="high",
                url=context.target,
                response_status=(
                    context.root_response.status_code
                    if context.root_response is not None
                    else "no HTTP response (TLS handshake)"
                ),
            )
        ]


def _inspect_tls(
    host: str,
    port: int,
    connect_host: str,
) -> tuple[str | None, datetime | None, str | None]:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((connect_host, port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                certificate = connection.getpeercert()
                not_after = (
                    certificate.get("notAfter")
                    if isinstance(certificate, dict)
                    else None
                )
                if not isinstance(not_after, str):
                    not_after = None
                expiry = (
                    datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    if not_after
                    else None
                )
                return connection.version(), expiry, None
    except ssl.SSLCertVerificationError as exc:
        return None, None, str(exc)[:200]


def _build_registry() -> list[Check]:
    checks: list[Check] = []
    header_checks = [
        (
            "csp",
            "Content Security Policy missing",
            "content-security-policy",
            "medium",
            "CWE-693",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        ),
        (
            "hsts",
            "Strict Transport Security missing",
            "strict-transport-security",
            "medium",
            "CWE-319",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        ),
        (
            "xframe",
            "Frame protection header missing",
            "x-frame-options",
            "medium",
            "CWE-1021",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        ),
        (
            "xcontent",
            "Content type protection header missing",
            "x-content-type-options",
            "low",
            "CWE-693",
            "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
        ),
        (
            "referrer",
            "Referrer Policy missing",
            "referrer-policy",
            "low",
            "CWE-200",
            "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
        ),
        (
            "permissions",
            "Permissions Policy missing",
            "permissions-policy",
            "low",
            "CWE-693",
            "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
        ),
    ]
    for check_id, title, header, severity, cwe, cvss_vector in header_checks:
        checks.append(
            PassiveCheck(
                id=f"headers.{check_id}",
                title=title,
                severity=severity,
                cwe=cwe,
                remediation=f"Configure the {header} response header for the application.",
                family="security_headers",
                kind="header",
                cvss_vector=cvss_vector,
                value=header,
            )
        )
    for flag, cwe in (("Secure", "CWE-614"), ("HttpOnly", "CWE-1004"), ("SameSite", "CWE-1275")):
        checks.append(
            PassiveCheck(
                id=f"cookies.{flag.lower()}",
                title=f"Cookie missing {flag} attribute",
                severity="medium",
                cwe=cwe,
                remediation=f"Set the {flag} attribute on cookies that contain sensitive state.",
                family="cookie_flags",
                kind="cookie",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                value=flag,
            )
        )
    checks.extend(
        [
            PassiveCheck(
                id="cors.misconfiguration",
                title="Potentially unsafe CORS policy",
                severity="high",
                cwe="CWE-942",
                remediation=(
                    "Allow only explicitly trusted origins and avoid credentialed "
                    "wildcard policies."
                ),
                family="cors",
                kind="cors",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
            ),
            PassiveCheck(
                id="tls.basics",
                title="TLS certificate or protocol issue",
                severity="high",
                cwe="CWE-295",
                remediation=(
                    "Use a currently supported TLS protocol and a valid certificate "
                    "for the target hostname."
                ),
                family="tls",
                kind="tls",
                cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ),
        ]
    )
    for path, check_id in (
        ("/.git/HEAD", "exposed.git"),
        ("/.env", "exposed.env"),
        ("/robots.txt", "exposed.robots"),
        ("/server-status", "exposed.server_status"),
    ):
        checks.append(
            PassiveCheck(
                id=check_id,
                title=f"Potentially sensitive file exposed: {path}",
                severity="high" if path != "/robots.txt" else "low",
                cwe="CWE-200",
                remediation=f"Restrict public access to {path} unless it is intentionally public.",
                family="information_disclosure",
                kind="exposed_path",
                cvss_vector=(
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                    if path != "/robots.txt"
                    else "CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
                ),
                value=path,
            )
        )
    checks.append(
        PassiveCheck(
            id="banner.disclosure",
            title="Server or technology banner disclosed",
            severity="low",
            cwe="CWE-200",
            remediation="Remove or minimize server and framework version headers.",
            family="information_disclosure",
            kind="banner",
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
        )
    )
    return checks


@dataclass
class ScanResult:
    target: str
    total_checks: int
    findings: list[dict[str, Any]]
    risk_flag: bool
    risk_score: float
    cvss_base: float | None
    exploit_chain: list[str]


class AdvancedScanner:
    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 5.0,
        max_redirects: int = 0,
        max_response_bytes: int = 65_536,
        user_agent: str = "AuthorizedPassiveScanner/1.0",
        allowed_ports: set[int] | None = None,
        allow_loopback: bool = False,
    ) -> None:
        self.registry = _build_registry()
        self.checks = self.registry
        self.transport = transport
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.max_response_bytes = max_response_bytes
        self.user_agent = user_agent
        self.allowed_ports = allowed_ports or {80, 443}
        self.allow_loopback = allow_loopback
        self.cvss = CVSSCalculator()

    def checks_summary(self) -> dict[str, int]:
        return {
            "implemented_count": len(self.registry),
            "planned_count": 0,
            "total_checks": len(self.registry),
        }

    async def scan_target(
        self,
        target: str,
        progress_callback: Callable[[int, int], Awaitable[None]] | None = None,
    ) -> ScanResult:
        checked_target = target
        findings: list[Finding] = []
        transport = self.transport or SafeHTTPTransport(allow_loopback=self.allow_loopback)
        safe_transport = transport if isinstance(transport, SafeHTTPTransport) else None
        async with httpx.AsyncClient(
            transport=transport,
            timeout=self.timeout,
            follow_redirects=False,
            headers={
                "User-Agent": self.user_agent,
                "Origin": "https://scanner-origin.invalid",
            },
        ) as client:
            context = ScanContext(
                target=checked_target,
                client=client,
                max_response_bytes=self.max_response_bytes,
                allowed_ports=self.allowed_ports,
                allow_loopback=self.allow_loopback,
                safe_transport=safe_transport,
                guard_targets=safe_transport is not None,
                approved_addresses={},
            )
            for _ in range(self.max_redirects + 1):
                try:
                    response = await context.get(checked_target)
                except httpx.HTTPError:
                    break
                context.root_response = response
                if response.status_code not in {301, 302, 303, 307, 308}:
                    break
                location = response.headers.get("location")
                if not location:
                    break
                redirect_target = urljoin(checked_target, location)
                if not _same_origin(target, redirect_target):
                    break
                checked_target = redirect_target
                context.target = checked_target
            for index, check in enumerate(self.registry, start=1):
                findings.extend(await check.run(context))
                if progress_callback is not None:
                    await progress_callback(index, len(self.registry))

        serialized = [asdict(finding) for finding in findings]
        for finding, payload in zip(findings, serialized, strict=True):
            payload["cvss_score"] = self.cvss.calculate_base_score(finding.cvss_vector)
        risk = score_findings(serialized)
        chains = _derive_chains(findings)
        return ScanResult(
            target=target,
            total_checks=len(self.registry),
            findings=copy.deepcopy(serialized),
            risk_flag=risk >= 7.0 or any(item.severity == "critical" for item in findings),
            risk_score=risk,
            cvss_base=max(
                (float(item["cvss_score"]) for item in serialized),
                default=None,
            ),
            exploit_chain=chains,
        )


def _derive_chains(findings: list[Finding]) -> list[str]:
    families = {finding.family for finding in findings}
    rules = [
        (
            {"information_disclosure", "cookie_flags"},
            ["sensitive-file-exposure", "weak-cookie-controls"],
        ),
        (
            {"cors", "cookie_flags"},
            ["unsafe-cross-origin-policy", "weak-cookie-controls"],
        ),
    ]
    for required, chain in rules:
        if required.issubset(families):
            return chain
    return []


SCANNER = AdvancedScanner(
    max_redirects=CONFIG.max_redirects,
    max_response_bytes=CONFIG.max_response_bytes,
    allowed_ports=set(CONFIG.allowed_scan_ports),
    allow_loopback=CONFIG.allow_unverified_local_targets,
)
