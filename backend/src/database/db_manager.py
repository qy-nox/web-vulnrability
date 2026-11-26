import asyncio
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine
from sqlalchemy.orm import selectinload

from src.database.models import (
    APIKeyRecord,
    AuditLog,
    Base,
    FindingRecord,
    ResultRecord,
    ScanRecord,
    UserRecord,
)


class DatabaseManager:
    def __init__(self, database_url: str) -> None:
        self.engine: AsyncEngine = create_async_engine(database_url, pool_pre_ping=True)
        self.sessions = async_sessionmaker(self.engine, expire_on_commit=False)
        self._initialized = False
        self._initialization_lock = asyncio.Lock()

    async def initialize(self) -> None:
        if self._initialized:
            return
        async with self._initialization_lock:
            if self._initialized:
                return
            if self.engine.url.drivername == "sqlite+aiosqlite":
                async with self.engine.begin() as connection:
                    await connection.run_sync(Base.metadata.create_all)
            self._initialized = True

    async def create_scan(self, target: str, owner: str | None = None) -> ScanRecord:
        await self.initialize()
        async with self.sessions() as session:
            record = ScanRecord(target=target, owner=owner, status="queued", progress=0)
            session.add(record)
            session.add(
                AuditLog(
                    user_id=None,
                    action="scan_queued",
                    details={"target": target},
                )
            )
            await session.commit()
            return record

    async def update_scan(
        self,
        scan_id: str,
        *,
        status: str | None = None,
        progress: int | None = None,
    ) -> None:
        await self.initialize()
        async with self.sessions() as session:
            record = await session.get(ScanRecord, scan_id)
            if record is None:
                return
            now = datetime.now(timezone.utc)
            if status is not None:
                record.status = status
                if status == "running" and record.started_at is None:
                    record.started_at = now
                if status in {"completed", "failed"}:
                    record.finished_at = now
            if progress is not None:
                record.progress = max(0, min(progress, 100))
            await session.commit()

    async def complete_scan(self, scan_id: str, result: Any) -> None:
        await self.initialize()
        async with self.sessions() as session:
            record = await session.get(ScanRecord, scan_id)
            if record is None:
                return
            record.status = "completed"
            record.progress = 100
            record.risk_score = result.risk_score
            record.risk_flag = result.risk_flag
            record.cvss_base = result.cvss_base
            record.exploit_chain = result.exploit_chain
            record.finished_at = datetime.now(timezone.utc)
            for finding in result.findings:
                session.add(
                    FindingRecord(
                        scan_id=scan_id,
                        check_id=finding["check_id"],
                        title=finding["title"],
                        description=finding.get("description", ""),
                        severity=finding["severity"],
                        family=finding["family"],
                        confidence=finding["confidence"],
                        cwe=finding.get("cwe"),
                        cvss=finding.get("cvss_score"),
                        cvss_vector=finding["cvss_vector"],
                        remediation=finding["remediation"],
                        evidence=finding["evidence"],
                    )
                )
            session.add(
                ResultRecord(
                    scan_id=scan_id,
                    target=record.target,
                    risk_score=result.risk_score,
                    risk_flag=result.risk_flag,
                    findings_count=len(result.findings),
                )
            )
            session.add(
                AuditLog(
                    user_id=None,
                    action="scan_completed",
                    details={"scan_id": scan_id, "findings": len(result.findings)},
                )
            )
            await session.commit()

    async def list_scans(self, *, limit: int, offset: int) -> tuple[list[ScanRecord], int]:
        await self.initialize()
        async with self.sessions() as session:
            total = await session.scalar(select(func.count()).select_from(ScanRecord))
            rows = await session.scalars(
                select(ScanRecord)
                .options(selectinload(ScanRecord.findings))
                .order_by(ScanRecord.created_at.desc())
                .offset(offset)
                .limit(limit)
            )
            return list(rows), int(total or 0)

    async def get_scan(self, scan_id: str) -> ScanRecord | None:
        await self.initialize()
        async with self.sessions() as session:
            result = await session.execute(
                select(ScanRecord)
                .where(ScanRecord.id == scan_id)
                .options(selectinload(ScanRecord.findings))
            )
            return result.scalar_one_or_none()

    async def list_vulnerabilities(
        self,
        *,
        scan_id: str | None,
        severity: str | None,
        limit: int,
        offset: int,
    ) -> tuple[list[FindingRecord], int]:
        await self.initialize()
        async with self.sessions() as session:
            statement = select(FindingRecord)
            count_statement = select(func.count()).select_from(FindingRecord)
            if scan_id is not None:
                statement = statement.where(FindingRecord.scan_id == scan_id)
                count_statement = count_statement.where(FindingRecord.scan_id == scan_id)
            if severity is not None:
                statement = statement.where(FindingRecord.severity == severity)
                count_statement = count_statement.where(FindingRecord.severity == severity)
            total = await session.scalar(count_statement)
            rows = await session.scalars(
                statement.order_by(FindingRecord.id).offset(offset).limit(limit)
            )
            return list(rows), int(total or 0)

    async def list_results(self, *, limit: int, offset: int) -> tuple[list[ResultRecord], int]:
        await self.initialize()
        async with self.sessions() as session:
            total = await session.scalar(select(func.count()).select_from(ResultRecord))
            rows = await session.scalars(
                select(ResultRecord)
                .order_by(ResultRecord.created_at.desc())
                .offset(offset)
                .limit(limit)
            )
            return list(rows), int(total or 0)

    async def add_user(self, email: str, role: str, key_hash: str) -> UserRecord:
        await self.initialize()
        async with self.sessions() as session:
            user = UserRecord(email=email, role=role)
            user.api_keys.append(APIKeyRecord(key_hash=key_hash, role=role))
            session.add(user)
            await session.commit()
            return user

    async def close(self) -> None:
        await self.engine.dispose()
