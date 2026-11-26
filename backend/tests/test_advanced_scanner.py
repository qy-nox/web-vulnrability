import asyncio

import httpx

from src.core.advanced_scanner import AdvancedScanner
from src.core.risk_scoring import score_findings
from src.database.db_manager import InMemoryDBManager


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
        {"url", "response_status", "observed"} <= set(finding["evidence"])
        for finding in findings
    )
    assert all(finding["cwe"].startswith("CWE-") for finding in findings)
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


def test_stored_findings_are_copied_and_risk_score_is_transparent() -> None:
    finding = {
        "check_id": "headers.csp",
        "title": "CSP missing",
        "severity": "high",
        "cwe": "CWE-693",
        "evidence": {"url": "https://target.example", "response_status": 200},
    }
    database = InMemoryDBManager()
    scan = database.add_scan("https://target.example", 3.0, False, [finding])
    finding["evidence"]["url"] = "changed"

    assert database.get_scan(scan.id).findings[0]["evidence"]["url"] == "https://target.example"
    assert score_findings([{"severity": "high"}, {"severity": "low"}]) == 4.0
    assert score_findings([]) == 0.0
