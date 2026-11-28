"""Configuration settings for VulnPay API Security Lab."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    """Immutable runtime configuration loaded from environment variables."""

    mode: str
    hints_enabled: bool
    jwt_secret: str
    database_url: str
    log_file: Path
    partner_base_url: str

    @property
    def is_fixed(self) -> bool:
        """Return True when the lab is running in remediated (fixed) mode."""
        return self.mode == "fixed"


def load_settings() -> Settings:
    """Load runtime settings from environment variables with safe local defaults."""
    mode = os.getenv("LAB_MODE", "vulnerable").strip().lower()
    if mode not in {"vulnerable", "fixed"}:
        mode = "vulnerable"

    hints_enabled = os.getenv("LAB_HINTS", "off").strip().lower() == "on"
    jwt_secret = os.getenv("JWT_SECRET", "vulnpay-dev-secret")

    default_db_path = (PROJECT_ROOT / "data" / "vulnpay.db").resolve()
    default_db_path.parent.mkdir(parents=True, exist_ok=True)
    database_url = os.getenv("DATABASE_URL", f"sqlite:///{default_db_path.as_posix()}")

    log_dir = Path(os.getenv("LOG_DIR", str(PROJECT_ROOT / "logs")))
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "access.log"

    partner_base_url = os.getenv("PARTNER_BASE_URL", "http://partner:9000").rstrip("/")

    return Settings(
        mode=mode,
        hints_enabled=hints_enabled,
        jwt_secret=jwt_secret,
        database_url=database_url,
        log_file=log_file,
        partner_base_url=partner_base_url,
    )
