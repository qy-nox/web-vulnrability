import copy
from datetime import datetime, timezone
from typing import Dict, List, Optional
from uuid import uuid4

from src.database.models import AuditLog, ResultRecord, ScanRecord, UserRecord, VulnerabilityRecord


class InMemoryDBManager:
    def __init__(self) -> None:
        self._records: List[ScanRecord] = []
        self._vulnerabilities: List[VulnerabilityRecord] = []
        self._results: List[ResultRecord] = []
        self._users: List[UserRecord] = [
            # Bootstrap users are deliberately not seeded with a known default identity.
        ]
        self._audit_logs: List[AuditLog] = []

    def add_scan(self, target: str, risk_score: float, risk_flag: bool, findings: List[dict]) -> ScanRecord:
        scan_id = str(uuid4())
        record = ScanRecord(
            id=scan_id,
            target=target,
            risk_score=risk_score,
            risk_flag=risk_flag,
            created_at=datetime.now(timezone.utc),
            findings=copy.deepcopy(findings),
        )
        self._records.append(record)

        result_id = str(uuid4())
        self._results.append(
            ResultRecord(
                id=result_id,
                scan_id=scan_id,
                target=target,
                risk_score=risk_score,
                risk_flag=risk_flag,
                findings_count=len(findings),
                created_at=record.created_at,
            )
        )

        for finding in findings:
            vuln_id = str(uuid4())
            severity = finding.get("severity", "low").lower()
            self._vulnerabilities.append(
                VulnerabilityRecord(
                    id=vuln_id,
                    scan_id=scan_id,
                    title=finding.get("title", "Unnamed vulnerability"),
                    description=finding.get("description", ""),
                    severity=severity,
                    vulnerability_type=finding.get("tier", "general"),
                    confidence="high" if severity in {"critical", "high"} else "medium",
                    cwe=finding.get("cwe"),
                    cvss=finding.get("cvss_score"),
                    parameter=str(finding.get("evidence", {}).get("url", "n/a")),
                    poc=str(finding.get("evidence", {})),
                    remediation=finding.get("remediation", "n/a"),
                )
            )

        self._audit_logs.append(
            AuditLog(
                id=str(uuid4()),
                action="scan_created",
                details={"scan_id": scan_id, "target": target},
                created_at=record.created_at,
            )
        )
        return record

    def list_scans(self) -> List[ScanRecord]:
        return copy.deepcopy(self._records)

    def get_scan(self, scan_id: str) -> Optional[ScanRecord]:
        record = next((record for record in self._records if record.id == scan_id), None)
        return copy.deepcopy(record)

    def list_vulnerabilities(self) -> List[VulnerabilityRecord]:
        return copy.deepcopy(self._vulnerabilities)

    def list_results(self) -> List[ResultRecord]:
        return copy.deepcopy(self._results)

    def initialize_schema(self) -> Dict[str, int]:
        self._audit_logs.append(
            AuditLog(
                id=f"audit-{len(self._audit_logs) + 1}",
                action="schema_initialized",
                details={"status": "ok"},
                created_at=datetime.now(timezone.utc),
            )
        )
        return {
            "scans": len(self._records),
            "vulnerabilities": len(self._vulnerabilities),
            "results": len(self._results),
            "users": len(self._users),
            "audit_logs": len(self._audit_logs),
        }
