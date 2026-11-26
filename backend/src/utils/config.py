from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ScannerConfig(BaseSettings):
    max_batch_targets: int = 10
    max_scan_duration_seconds: int = 120
    max_concurrent_scans: int = 5
    max_requests_per_minute: int = 30
    max_redirects: int = 5
    max_response_bytes: int = 65_536
    allowed_scan_ports: list[int] = Field(default_factory=lambda: [80, 443])
    allow_unverified_local_targets: bool = False
    allowed_origins: list[str] = Field(default_factory=list)
    api_key_hashes: dict[str, Literal["admin", "analyst", "read-only"]] = Field(
        default_factory=dict
    )

    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[3] / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


CONFIG = ScannerConfig()
