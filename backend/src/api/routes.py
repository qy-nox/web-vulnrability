import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field, HttpUrl

from src.core.advanced_scanner import SCANNER
from src.database.db_manager import InMemoryDBManager
from src.reporting.report_generator import ReportGenerator
from src.utils.config import CONFIG

router = APIRouter()
DB = InMemoryDBManager()
REPORTER = ReportGenerator()
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low"}
logger = logging.getLogger(__name__)


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class ScanRequest(BaseModel):
    url: HttpUrl


class BatchScanRequest(BaseModel):
    urls: list[HttpUrl] = Field(min_length=1, max_length=CONFIG.max_batch_targets)


@router.get("/api/v1/health")
@router.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "passive-web-vulnerability-scanner"}


@router.get("/api/v1/checks/summary")
@router.get("/api/checks/summary")
def checks_summary() -> dict[str, int]:
    return SCANNER.checks_summary()


async def _run_scan(url: str) -> dict[str, Any]:
    try:
        result = await SCANNER.scan_target(url)
        record = DB.add_scan(result.target, result.risk_score, result.risk_flag, result.findings)
        report = REPORTER.generate_json_report(result.__dict__)
    except Exception as exc:
        logger.exception("Scan execution failed")
        raise HTTPException(status_code=500, detail="Scan execution failed") from exc
    return {"scan_id": record.id, "status": "completed", "report": report}


@router.post("/api/v1/scan")
@router.post("/api/scan")
async def scan(request: ScanRequest) -> dict[str, Any]:
    return await _run_scan(str(request.url))


@router.post("/api/v1/scan/batch")
async def scan_batch(request: BatchScanRequest) -> dict[str, Any]:
    outputs: list[dict[str, Any]] = []
    for url in request.urls:
        target = str(url)
        try:
            outputs.append({"target": target, **(await _run_scan(target))})
        except HTTPException as exc:
            outputs.append({"target": target, "status": "failed", "error": exc.detail})
    return {"count": len(outputs), "results": outputs}


@router.get("/api/v1/scans")
def list_scans() -> dict[str, Any]:
    records = DB.list_scans()
    return {
        "count": len(records),
        "items": [
            {
                "id": record.id,
                "target": record.target,
                "risk_score": record.risk_score,
                "risk_flag": record.risk_flag,
                "created_at": _utc_iso(record.created_at),
            }
            for record in records
        ],
    }


@router.get("/api/v1/scan/{scan_id}")
@router.get("/api/scan/{scan_id}")
def get_scan(scan_id: str) -> dict[str, Any]:
    record = DB.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {
        "scan_id": record.id,
        "target": record.target,
        "risk_score": record.risk_score,
        "risk_flag": record.risk_flag,
        "findings_count": len(record.findings),
        "findings": record.findings,
        "created_at": _utc_iso(record.created_at),
    }


@router.get("/api/v1/vulnerabilities")
@router.get("/api/vulnerabilities")
def list_vulnerabilities(severity: str | None = Query(default=None)) -> dict[str, Any]:
    if severity and severity.lower() not in ALLOWED_SEVERITIES:
        raise HTTPException(status_code=400, detail="severity must be one of critical/high/medium/low")
    rows = DB.list_vulnerabilities()
    if severity:
        rows = [row for row in rows if row.severity.lower() == severity.lower()]
    return {
        "count": len(rows),
        "items": [
            {
                "id": row.id,
                "scan_id": row.scan_id,
                "title": row.title,
                "description": row.description,
                "severity": row.severity,
                "vulnerability_type": row.vulnerability_type,
                "confidence": row.confidence,
                "cvss_score": row.cvss,
                "cwe": row.cwe,
                "affected_parameter": row.parameter,
                "proof_of_concept": row.poc,
                "remediation": row.remediation,
            }
            for row in rows
        ],
    }


@router.get("/api/v1/report/{scan_id}")
@router.get("/api/report/{scan_id}")
def get_report(scan_id: str) -> dict[str, Any]:
    record = DB.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    payload = {
        "target": record.target,
        "risk_score": record.risk_score,
        "risk_flag": record.risk_flag,
        "findings": record.findings,
        "total_checks": SCANNER.checks_summary()["total_checks"],
    }
    report = REPORTER.generate_json_report(payload)
    return {"scan_id": scan_id, "formats": ["html", "pdf", "json", "csv"], "report": report}


@router.get("/api/v1/results")
@router.get("/api/results")
def get_results() -> dict[str, Any]:
    rows = DB.list_results()
    return {
        "count": len(rows),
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
