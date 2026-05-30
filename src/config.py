"""Application configuration management using Pydantic Settings."""

from pathlib import Path
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Global application settings loaded from environment variables."""

    # Application
    app_name: str = "AI-IDS"
    app_env: str = "development"
    debug: bool = True
    log_level: str = "INFO"

    # API
    api_host: str = "0.0.0.0"
    api_port: int = 8000
    api_secret_key: str = "change-this-to-a-secure-random-key"

    # Network Capture
    capture_interface: str = "eth0"
    capture_filter: str = ""
    capture_timeout: int = 0
    max_packet_buffer: int = 10000

    # ML Model
    model_path: Path = Path("./models/")
    model_retrain_interval: int = 3600
    anomaly_threshold: float = 0.7
    confidence_threshold: float = 0.85

    # Database
    database_url: str = "sqlite+aiosqlite:///./data/ids.db"

    # Alerting
    alert_email_enabled: bool = False
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    alert_recipients: str = ""

    # WebSocket
    ws_max_connections: int = 100
    ws_heartbeat_interval: int = 30

    # Rate Limiting
    alert_cooldown_seconds: int = 60
    max_alerts_per_minute: int = 30

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


settings = Settings()

# Ensure directories exist
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
LOGS_DIR = BASE_DIR / "logs"

for d in [DATA_DIR, MODELS_DIR, LOGS_DIR]:
    d.mkdir(parents=True, exist_ok=True)
