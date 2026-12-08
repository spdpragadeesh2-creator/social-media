"""Runtime configuration for IntraSocial."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def _default_data_dir() -> Path:
    base = os.getenv("INTRASOCIAL_DATA_DIR")
    if base:
        return Path(base)
    return Path.cwd() / "data"


def _load_or_create_secret(secret_file: Path) -> str:
    env_secret = os.getenv("INTRASOCIAL_SECRET_KEY")
    if env_secret:
        return env_secret
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        return secret_file.read_text(encoding="utf-8").strip()
    generated = secrets.token_hex(32)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


@dataclass(frozen=True)
class Settings:
    """Application settings resolved from environment variables or defaults."""

    app_name: str
    data_dir: Path
    db_path: Path
    secret_key: str
    api_host: str
    api_port: int
    ui_host: str
    ui_port: int
    api_base_url: str
    token_ttl_seconds: int
    default_feed_batch_size: int


def get_settings() -> Settings:
    """Construct current Settings from environment variables."""
    data_dir = _default_data_dir()
    db_path = Path(os.getenv("INTRASOCIAL_DB_PATH", str(data_dir / "intrasocial.db")))
    secret_file = data_dir / ".server_secret"
    secret_key = _load_or_create_secret(secret_file)
    api_host = os.getenv("INTRASOCIAL_API_HOST", "0.0.0.0")
    api_port = int(os.getenv("INTRASOCIAL_API_PORT", "8000"))
    ui_host = os.getenv("INTRASOCIAL_UI_HOST", "0.0.0.0")
    ui_port = int(os.getenv("INTRASOCIAL_UI_PORT", "8501"))
    api_base_url = os.getenv("INTRASOCIAL_API_URL", f"http://127.0.0.1:{api_port}")
    token_ttl_seconds = int(os.getenv("INTRASOCIAL_TOKEN_TTL", "43200"))  # 12 hours
    default_feed_batch_size = int(os.getenv("INTRASOCIAL_FEED_BATCH_SIZE", "10"))

    return Settings(
        app_name="IntraSocial",
        data_dir=data_dir,
        db_path=db_path,
        secret_key=secret_key,
        api_host=api_host,
        api_port=api_port,
        ui_host=ui_host,
        ui_port=ui_port,
        api_base_url=api_base_url.rstrip("/"),
        token_ttl_seconds=token_ttl_seconds,
        default_feed_batch_size=default_feed_batch_size,
    )
