from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def default_data_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    if base:
        return Path(base) / "eShok" / "AppManager"
    return Path.home() / ".local" / "share" / "eshok-app-manager"


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    host: str = "127.0.0.1"
    port: int = 8787
    token_ttl_hours: int = 12

    @property
    def database_path(self) -> Path:
        return self.data_dir / "data" / "app-manager.sqlite3"

    @classmethod
    def from_env(cls) -> "Settings":
        data_dir = Path(os.environ.get("ESHOK_APP_MANAGER_DATA", default_data_dir()))
        host = os.environ.get("ESHOK_APP_MANAGER_HOST", "127.0.0.1")
        port = int(os.environ.get("ESHOK_APP_MANAGER_PORT", "8787"))
        ttl = int(os.environ.get("ESHOK_APP_MANAGER_TOKEN_TTL_HOURS", "12"))
        if not 1 <= port <= 65535:
            raise ValueError("ESHOK_APP_MANAGER_PORT must be between 1 and 65535")
        if not 1 <= ttl <= 24 * 30:
            raise ValueError("Token TTL must be between 1 hour and 30 days")
        return cls(data_dir=data_dir, host=host, port=port, token_ttl_hours=ttl)
