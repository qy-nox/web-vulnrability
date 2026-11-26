from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient

from src.api.app import app
from src.api import routes
from src.api import auth
from src.core.advanced_scanner import ScanResult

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
    assert unauthenticated_client.get(
        "/api/v1/checks/summary",
        headers={"X-API-Key": "invalid-key"},
    ).status_code == 401
    assert unauthenticated_client.get(
        "/api/v1/checks/summary",
        headers={"X-API-Key": ADMIN_KEY},
    ).status_code == 200
    assert unauthenticated_client.get(
        "/api/v1/results",
        headers={"X-API-Key": READ_ONLY_KEY},
    ).status_code == 200
    assert unauthenticated_client.post(
        "/api/v1/scan",
        headers={"X-API-Key": READ_ONLY_KEY},
        json={"url": "https://example.com"},
    ).status_code == 403


def test_websocket_requires_api_key() -> None:
    try:
        with unauthenticated_client.websocket_connect("/ws/alerts"):
            raise AssertionError("unauthenticated WebSocket unexpectedly connected")
    except WebSocketDisconnect as exc:
        assert exc.code == 4401

    with client.websocket_connect(f"/ws/alerts?api_key={ADMIN_KEY}") as websocket:
        assert websocket.receive_json()["event"] == "connected"


def test_scan_and_results_endpoints(monkeypatch) -> None:
    async def verify_ownership(*_args, **_kwargs) -> bool:
        return True

    async def scan_target(target: str) -> ScanResult:
        return _result(target)

    monkeypatch.setattr(routes, "verify_target_ownership", verify_ownership)
    monkeypatch.setattr(routes.SCANNER, "scan_target", scan_target)
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "verification_token": "test-token"},
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "completed"
    scan_id = payload["scan_id"]

    detail = client.get(f"/api/scan/{scan_id}")
    assert detail.status_code == 200
    assert detail.json()["scan_id"] == scan_id

    vulnerabilities = client.get("/api/vulnerabilities")
    assert vulnerabilities.status_code == 200
    assert vulnerabilities.json()["count"] >= 1
    first = vulnerabilities.json()["items"][0]
    assert first["cwe"] == "CWE-693"
    assert first["cvss_score"] is None
    assert client.get("/api/vulnerabilities?severity=invalid").status_code == 400

    report = client.get(f"/api/report/{scan_id}")
    assert report.status_code == 200
    assert "json" in report.json()["formats"]

    results = client.get("/api/results")
    assert results.status_code == 200
    assert results.json()["count"] >= 1


def test_scan_errors_are_generic(monkeypatch) -> None:
    async def verify_ownership(*_args, **_kwargs) -> bool:
        return True

    async def fail_scan(_target: str) -> ScanResult:
        raise RuntimeError("sensitive internal details")

    monkeypatch.setattr(routes, "verify_target_ownership", verify_ownership)
    monkeypatch.setattr(routes.SCANNER, "scan_target", fail_scan)
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "verification_token": "test-token"},
    )
    assert response.status_code == 500
    assert "sensitive internal details" not in response.text


def test_batch_scan_continues_when_a_target_fails(monkeypatch) -> None:
    async def verify_ownership(*_args, **_kwargs) -> bool:
        return True

    async def scan_target(target: str) -> ScanResult:
        if "bad.example" in target:
            raise RuntimeError("internal detail")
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
    assert response.status_code == 200
    payload = response.json()
    assert payload["count"] == 2
    assert payload["results"][0]["target"] == "https://example.com/"
    assert payload["results"][0]["status"] == "completed"
    assert payload["results"][1]["target"] == "https://bad.example.com/"
    assert payload["results"][1]["status"] == "failed"
