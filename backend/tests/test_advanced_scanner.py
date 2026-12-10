import asyncio

import httpx
from src.core.advanced_scanner import AdvancedScanner, ScanResult
from src.core.risk_scoring import score_findings
from src.database.db_manager import DatabaseManager


def test_passive_checks_report_observed_evidence_and_only_get() -> None:
    methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers=[
                    ("set-cookie", "session=abc"),
                    ("access-control-allow-origin", request.headers["origin"]),
                    ("server", "ExampleServer/1.2"),
                ],
                request=request,
            )
        return httpx.Response(200, text="ref: refs/heads/main\n", request=request)

    scanner = AdvancedScanner(transport=httpx.MockTransport(handler))
    result = asyncio.run(scanner.scan_target("http://target.example/"))
    findings = result.findings

    assert result.total_checks == 16
    assert result.risk_flag is True
    assert result.exploit_chain == [
        "sensitive-file-exposure",
        "weak-cookie-controls",
    ]
    assert {finding["check_id"] for finding in findings} >= {
        "headers.csp",
        "cookies.secure",
        "cors.misconfiguration",
        "exposed.git",
        "banner.disclosure",
    }
    assert all(
        {"url", "response_status", "observed"} <= set(finding["evidence"]) for finding in findings
    )
    assert all(finding["cwe"].startswith("CWE-") for finding in findings)
    assert all(finding["cvss_score"] > 0 for finding in findings)
    assert result.cvss_base == max(finding["cvss_score"] for finding in findings)
    assert set(methods) == {"GET"}
    assert scanner.checks_summary() == {
        "implemented_count": 16,
        "planned_count": 0,
        "total_checks": 16,
    }


def test_scanner_uses_custom_agent_redirect_limit_and_response_cap() -> None:
    received_agents: list[str] = []
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        received_agents.append(request.headers["user-agent"])
        seen_paths.append(request.url.path)
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/app"}, request=request)
        return httpx.Response(200, content=b"x" * 1000, request=request)

    scanner = AdvancedScanner(
        transport=httpx.MockTransport(handler),
        max_redirects=1,
        max_response_bytes=32,
        user_agent="AuthorizedTest/2.0",
    )
    result = asyncio.run(scanner.scan_target("http://target.example/"))

    assert all(agent == "AuthorizedTest/2.0" for agent in received_agents)
    assert seen_paths[:2] == ["/", "/app"]
    assert all(len(str(finding["evidence"]["observed"])) <= 500 for finding in result.findings)


def test_scanner_does_not_follow_cross_origin_redirects() -> None:
    requested_hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_hosts.append(request.url.host)
        return httpx.Response(
            302,
            headers={"location": "https://other.example/"},
            request=request,
        )

    scanner = AdvancedScanner(
        transport=httpx.MockTransport(handler),
        max_redirects=1,
    )
    asyncio.run(scanner.scan_target("https://target.example/"))

    assert requested_hosts
    assert set(requested_hosts) == {"target.example"}


def test_stored_findings_are_copied_and_risk_score_is_transparent() -> None:
    evidence: dict[str, str | int] = {
        "url": "https://target.example",
        "response_status": 200,
    }
    finding = {
        "check_id": "headers.csp",
        "title": "CSP missing",
        "severity": "high",
        "cwe": "CWE-693",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "cvss_score": 4.3,
        "evidence": evidence,
    }

    async def verify_storage() -> None:
        database = DatabaseManager("sqlite+aiosqlite:///:memory:")
        scan = await database.create_scan("https://target.example")
        result = ScanResult(
            target="https://target.example",
            total_checks=16,
            findings=[
                {
                    **finding,
                    "family": "security_headers",
                    "confidence": "high",
                    "remediation": "Configure a CSP.",
                }
            ],
            risk_flag=False,
            risk_score=3.0,
            cvss_base=None,
            exploit_chain=[],
        )
        await database.complete_scan(scan.id, result)
        evidence["url"] = "changed"
        stored = await database.get_scan(scan.id)
        assert stored is not None
        assert stored.findings[0].evidence["url"] == "https://target.example"
        await database.close()

    asyncio.run(verify_storage())
    assert score_findings([{"severity": "high"}, {"severity": "low"}]) == 4.0
    assert score_findings([]) == 0.0
