from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient
from src.api import auth, routes
from src.api.app import app
from src.core.advanced_scanner import ScanResult
from src.utils.url_guard import TargetOwnershipError

ADMIN_KEY = "unit-test-admin-key"
READ_ONLY_KEY = "unit-test-read-only-key"
auth.API_KEY_HASHES[auth.hash_api_key(ADMIN_KEY)] = "admin"
auth.API_KEY_HASHES[auth.hash_api_key(READ_ONLY_KEY)] = "read-only"
client = TestClient(app, headers={"X-API-Key": ADMIN_KEY})
unauthenticated_client = TestClient(app)


def _result(target: str) -> ScanResult:
    return ScanResult(
        target=target,
        total_checks=16,
        findings=[
            {
                "check_id": "headers.csp",
                "title": "Content Security Policy missing",
                "severity": "medium",
                "cwe": "CWE-693",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
                "cvss_score": 4.3,
                "confidence": "high",
                "family": "security_headers",
                "remediation": "Configure Content-Security-Policy.",
                "evidence": {
                    "url": target,
                    "response_status": 200,
                    "observed": "content-security-policy header is absent",
                },
            }
        ],
        risk_flag=False,
        risk_score=2.0,
        cvss_base=None,
        exploit_chain=[],
    )


def test_health_and_checks_summary_endpoints() -> None:
    root = unauthenticated_client.get("/")
    assert root.status_code == 200
    assert root.json() == {
        "name": "Passive Web Vulnerability Scanner",
        "version": "1.0.0",
        "checks": 16,
    }

    response = unauthenticated_client.get("/api/v1/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

    summary = client.get("/api/v1/checks/summary").json()
    assert summary == {
        "implemented_count": 16,
        "planned_count": 0,
        "total_checks": 16,
    }


def test_api_key_authentication_and_role_restrictions() -> None:
    assert unauthenticated_client.get("/api/v1/checks/summary").status_code == 401
    assert (
        unauthenticated_client.get(
            "/api/v1/checks/summary",
            headers={"X-API-Key": "invalid-key"},
        ).status_code
        == 401
    )
    assert (
        unauthenticated_client.get(
            "/api/v1/checks/summary",
            headers={"X-API-Key": ADMIN_KEY},
        ).status_code
        == 200
    )
    assert (
        unauthenticated_client.get(
            "/api/v1/results",
            headers={"X-API-Key": READ_ONLY_KEY},
        ).status_code
        == 200
    )
    assert (
        unauthenticated_client.post(
            "/api/v1/scan",
            headers={"X-API-Key": READ_ONLY_KEY},
            json={"url": "https://example.com"},
        ).status_code
        == 403
    )


def test_websocket_requires_api_key() -> None:
    for path in ("/ws/alerts", f"/ws/alerts?api_key={ADMIN_KEY}"):
        with pytest.raises(WebSocketDisconnect) as exc:
            with unauthenticated_client.websocket_connect(path):
                raise AssertionError("unauthenticated WebSocket unexpectedly connected")
        assert exc.value.code == 4401

    ticket_response = client.post("/api/v1/ws-ticket")
    assert ticket_response.status_code == 200
    ticket = ticket_response.json()["ticket"]

    with client.websocket_connect(f"/ws/alerts?ticket={ticket}") as websocket:
        assert websocket.receive_json()["event"] == "connected"
        websocket.send_text("ping")
        assert websocket.receive_json() == {"event": "pong"}

    try:
        with client.websocket_connect(f"/ws/alerts?ticket={ticket}"):
            raise AssertionError("reused WebSocket ticket unexpectedly connected")
    except WebSocketDisconnect as exc:
        assert exc.code == 4401


def test_websocket_ticket_requires_api_key() -> None:
    assert unauthenticated_client.post("/api/v1/ws-ticket").status_code == 401


def test_scan_and_results_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    async def verify_ownership(*_args: Any, **_kwargs: Any) -> bool:
        return True

    async def scan_target(
        target: str,
        progress_callback: Callable[[int, int], Awaitable[None]] | None = None,
    ) -> ScanResult:
        if progress_callback:
            await progress_callback(16, 16)
        return _result(target)

    monkeypatch.setattr(routes, "verify_target_ownership", verify_ownership)
    monkeypatch.setattr(routes.SCANNER, "scan_target", scan_target)
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "verification_token": "test-token"},
    )
    assert response.status_code == 202
    payload = response.json()
    assert payload["status"] == "queued"
    scan_id = payload["scan_id"]

    detail = client.get(f"/api/scan/{scan_id}")
    assert detail.status_code == 200
    assert detail.json()["scan_id"] == scan_id
    assert detail.json()["status"] == "completed"

    vulnerabilities = client.get("/api/vulnerabilities")
    assert vulnerabilities.status_code == 200
    assert vulnerabilities.json()["count"] >= 1
    first = vulnerabilities.json()["items"][0]
    assert first["cwe"] == "CWE-693"
    assert first["cvss_score"] == 4.3
    assert first["cvss_vector"].startswith("CVSS:3.1/")
    assert client.get("/api/vulnerabilities?severity=invalid").status_code == 400
    filtered = client.get(
        f"/api/v1/vulnerabilities?scan_id={scan_id}&severity=medium&limit=1&offset=0"
    )
    assert filtered.json()["total"] == 1
    assert len(filtered.json()["items"]) == 1
    assert filtered.json()["items"][0]["scan_id"] == scan_id

    report = client.get(f"/api/report/{scan_id}?format=json")
    assert report.status_code == 200
    assert report.json()["technical_details"]["scan_id"] == scan_id
    assert report.headers["deprecation"] == "true"
    assert client.get(f"/api/v1/report/{scan_id}?format=unsupported").status_code == 415
    assert (
        client.get(f"/api/v1/report/{scan_id}?format=csv")
        .headers["content-type"]
        .startswith("text/csv")
    )
    assert (
        client.get(f"/api/v1/report/{scan_id}?format=html")
        .headers["content-type"]
        .startswith("text/html")
    )
    assert client.get(f"/api/v1/report/{scan_id}?format=pdf").content.startswith(b"%PDF")

    results = client.get("/api/results")
    assert results.status_code == 200
    assert results.json()["count"] >= 1
    assert client.get("/api/v1/results?limit=1&offset=0").json()["total"] >= 1
    assert client.get("/api/v1/scans?limit=1&offset=0").json()["total"] >= 1


def test_scan_errors_are_generic(monkeypatch: pytest.MonkeyPatch) -> None:
    async def verify_ownership(*_args: Any, **_kwargs: Any) -> bool:
        return True

    async def fail_scan(
        _target: str,
        progress_callback: Callable[[int, int], Awaitable[None]] | None = None,
    ) -> ScanResult:
        raise RuntimeError("sensitive internal details")

    monkeypatch.setattr(routes, "verify_target_ownership", verify_ownership)
    monkeypatch.setattr(routes.SCANNER, "scan_target", fail_scan)
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "verification_token": "test-token"},
    )
    assert response.status_code == 202
    assert "sensitive internal details" not in response.text
    assert client.get(f"/api/v1/scans/{response.json()['scan_id']}").json()["status"] == "failed"


def test_batch_scan_continues_when_a_target_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def verify_ownership(target: str, *_args: Any, **_kwargs: Any) -> bool:
        if "bad.example" in target:
            raise TargetOwnershipError("private message")
        return True

    async def scan_target(
        target: str,
        progress_callback: Callable[[int, int], Awaitable[None]] | None = None,
    ) -> ScanResult:
        return _result(target)

    monkeypatch.setattr(routes, "verify_target_ownership", verify_ownership)
    monkeypatch.setattr(routes.SCANNER, "scan_target", scan_target)
    response = client.post(
        "/api/v1/scan/batch",
        json={
            "urls": ["https://example.com", "https://bad.example.com"],
            "verification_token": "test-token",
        },
    )
    assert response.status_code == 202
    payload = response.json()
    assert payload["count"] == 2
    assert payload["results"][0]["target"] == "https://example.com/"
    assert payload["results"][0]["status"] == "queued"
    assert "scan_id" in payload["results"][0]
    assert payload["results"][1]["target"] == "https://bad.example.com/"
    assert payload["results"][1]["status"] == "failed"
    assert "error" in payload["results"][1]
