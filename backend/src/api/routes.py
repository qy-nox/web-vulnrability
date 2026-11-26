import asyncio
import json
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field, HttpUrl

from src.api.auth import Principal, require_auth, require_roles
from src.api.broadcaster import BROADCASTER
from src.api.rate_limit import enforce_rate_limit
from src.core.advanced_scanner import SCANNER
from src.database.db_manager import DatabaseManager
from src.database.models import FindingRecord, ScanRecord
from src.reporting.report_generator import ReportGenerator
from src.utils.config import CONFIG
from src.utils.url_guard import TargetOwnershipError, TargetRejected, verify_target_ownership

router = APIRouter()
DB = DatabaseManager(CONFIG.database_url)
REPORTER = ReportGenerator()
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low"}
logger = logging.getLogger(__name__)
SCAN_SEMAPHORE = asyncio.Semaphore(CONFIG.max_concurrent_scans)
__all__ = ["DB", "SCANNER", "router"]


def _utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    normalized = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return normalized.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _finding_payload(finding: FindingRecord) -> dict[str, Any]:
    return {
        "id": finding.id,
        "check_id": finding.check_id,
        "scan_id": finding.scan_id,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "vulnerability_type": finding.family,
        "family": finding.family,
        "confidence": finding.confidence,
        "cvss_score": finding.cvss,
        "cvss_vector": finding.cvss_vector,
        "cwe": finding.cwe,
        "evidence": finding.evidence,
        "affected_parameter": finding.evidence.get("url"),
        "proof_of_concept": finding.evidence,
        "remediation": finding.remediation,
    }


def _scan_payload(record: ScanRecord) -> dict[str, Any]:
    return {
        "scan_id": record.id,
        "target": record.target,
        "owner": record.owner,
        "status": record.status,
        "progress": record.progress,
        "risk_score": record.risk_score,
        "risk_flag": record.risk_flag,
        "cvss_base": record.cvss_base,
        "exploit_chain": record.exploit_chain,
        "findings_count": len(record.findings),
        "findings": [_finding_payload(finding) for finding in record.findings],
        "created_at": _utc_iso(record.created_at),
        "started_at": _utc_iso(record.started_at),
        "finished_at": _utc_iso(record.finished_at),
    }


class ScanRequest(BaseModel):
    url: HttpUrl
    verification_token: str | None = None


class BatchScanRequest(BaseModel):
    urls: list[HttpUrl] = Field(min_length=1, max_length=CONFIG.max_batch_targets)
    verification_token: str | None = None


@router.get("/api/v1/health")
@router.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "passive-web-vulnerability-scanner"}


@router.get("/api/v1/checks/summary")
@router.get("/api/checks/summary")
def checks_summary(_: Principal = Depends(require_auth)) -> dict[str, int]:
    return SCANNER.checks_summary()


async def _execute_scan(scan_id: str, target: str) -> None:
    await DB.update_scan(scan_id, status="running", progress=0)
    await BROADCASTER.publish(
        {"event": "scan_status", "scan_id": scan_id, "status": "running", "progress": 0}
    )

    async def report_progress(completed: int, total: int) -> None:
        progress = round(completed / total * 100)
        await DB.update_scan(scan_id, progress=progress)
        await BROADCASTER.publish(
            {
                "event": "scan_progress",
                "scan_id": scan_id,
                "status": "running",
                "progress": progress,
            }
        )

    try:
        async with SCAN_SEMAPHORE:
            result = await asyncio.wait_for(
                SCANNER.scan_target(target, progress_callback=report_progress),
                timeout=CONFIG.max_scan_duration_seconds,
            )
        await DB.complete_scan(scan_id, result)
        await BROADCASTER.publish(
            {
                "event": "scan_completed",
                "scan_id": scan_id,
                "status": "completed",
                "progress": 100,
                "findings_count": len(result.findings),
            }
        )
        for finding in result.findings:
            await BROADCASTER.publish(
                {
                    "event": "finding",
                    "scan_id": scan_id,
                    "severity": finding["severity"],
                    "title": finding["title"],
                    "evidence": finding["evidence"],
                }
            )
    except Exception:
        logger.exception("Scan execution failed for scan_id=%s", scan_id)
        await DB.update_scan(scan_id, status="failed")
        await BROADCASTER.publish({"event": "scan_status", "scan_id": scan_id, "status": "failed"})


async def _queue_scan(
    target: str,
    verification_token: str | None,
    owner: str,
    background_tasks: BackgroundTasks,
) -> dict[str, str]:
    try:
        await verify_target_ownership(
            target,
            verification_token,
            allowed_ports=set(CONFIG.allowed_scan_ports),
            allow_unverified_local_targets=CONFIG.allow_unverified_local_targets,
        )
    except TargetOwnershipError as exc:
        raise HTTPException(status_code=403, detail="Target ownership verification failed") from exc
    except TargetRejected as exc:
        raise HTTPException(status_code=400, detail="Target URL is not allowed") from exc

    record = await DB.create_scan(target, owner)
    background_tasks.add_task(_execute_scan, record.id, target)
    await BROADCASTER.publish(
        {"event": "scan_status", "scan_id": record.id, "status": "queued", "progress": 0}
    )
    return {"target": target, "scan_id": record.id, "status": "queued"}


@router.post("/api/v1/scan", status_code=status.HTTP_202_ACCEPTED)
@router.post("/api/scan", status_code=status.HTTP_202_ACCEPTED)
async def scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks,
    _: None = Depends(enforce_rate_limit),
    principal: Principal = Depends(require_roles("admin", "analyst")),
) -> dict[str, str]:
    return await _queue_scan(
        str(request.url),
        request.verification_token,
        principal.key_id,
        background_tasks,
    )


@router.post("/api/v1/scan/batch", status_code=status.HTTP_202_ACCEPTED)
async def scan_batch(
    request: BatchScanRequest,
    background_tasks: BackgroundTasks,
    _: None = Depends(enforce_rate_limit),
    principal: Principal = Depends(require_roles("admin", "analyst")),
) -> dict[str, Any]:
    outputs: list[dict[str, str]] = []
    for url in request.urls:
        target = str(url)
        try:
            outputs.append(
                await _queue_scan(
                    target,
                    request.verification_token,
                    principal.key_id,
                    background_tasks,
                )
            )
        except HTTPException:
            outputs.append(
                {"target": target, "status": "failed", "error": "Scan could not be queued"}
            )
    return {"count": len(outputs), "results": outputs}


@router.get("/api/v1/scans")
async def list_scans(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _: Principal = Depends(require_auth),
) -> dict[str, Any]:
    records, total = await DB.list_scans(limit=limit, offset=offset)
    return {
        "count": total,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_scan_payload(record) for record in records],
    }


@router.get("/api/v1/scans/{scan_id}")
@router.get("/api/v1/scan/{scan_id}")
@router.get("/api/scan/{scan_id}")
async def get_scan(scan_id: str, _: Principal = Depends(require_auth)) -> dict[str, Any]:
    record = await DB.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _scan_payload(record)


@router.get("/api/v1/vulnerabilities")
@router.get("/api/vulnerabilities")
async def list_vulnerabilities(
    scan_id: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _: Principal = Depends(require_auth),
) -> dict[str, Any]:
    normalized_severity = severity.lower() if severity else None
    if normalized_severity and normalized_severity not in ALLOWED_SEVERITIES:
        raise HTTPException(
            status_code=400, detail="severity must be one of critical/high/medium/low"
        )
    rows, total = await DB.list_vulnerabilities(
        scan_id=scan_id,
        severity=normalized_severity,
        limit=limit,
        offset=offset,
    )
    return {
        "count": total,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_finding_payload(row) for row in rows],
    }


@router.get("/api/v1/report/{scan_id}")
@router.get("/api/report/{scan_id}")
async def get_report(
    scan_id: str,
    format: str = Query(default="json"),
    _: Principal = Depends(require_auth),
) -> Response:
    record = await DB.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if format not in {"json", "csv", "html", "pdf"}:
        raise HTTPException(status_code=415, detail="Unsupported report format")
    if record.status != "completed":
        raise HTTPException(status_code=409, detail="Report is not ready")
    payload = _scan_payload(record)
    if format == "json":
        return Response(
            content=json.dumps(REPORTER.generate_json_report(payload)),
            media_type="application/json",
        )
    if format == "csv":
        return Response(
            content=REPORTER.generate_csv_report(payload),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.csv"'},
        )
    if format == "html":
        return Response(
            content=REPORTER.generate_html_report(payload),
            media_type="text/html; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.html"'},
        )
    return Response(
        content=REPORTER.generate_pdf_report(payload),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="scan-{scan_id}.pdf"'},
    )


@router.get("/api/v1/results")
@router.get("/api/results")
async def get_results(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _: Principal = Depends(require_auth),
) -> dict[str, Any]:
    rows, total = await DB.list_results(limit=limit, offset=offset)
    return {
        "count": total,
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [
            {
                "id": row.id,
                "scan_id": row.scan_id,
                "target": row.target,
                "risk_score": row.risk_score,
                "risk_flag": row.risk_flag,
                "findings_count": row.findings_count,
                "created_at": _utc_iso(row.created_at),
            }
            for row in rows
        ],
    }
