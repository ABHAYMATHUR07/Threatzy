"""
Threatzy Backend Configuration
"""
import os
from pathlib import Path
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DEFAULT_SQLITE_DB_PATH = Path(BASE_DIR) / "data" / "threatzy.db"


class Config:
    """Base configuration."""
    SECRET_KEY = os.environ.get("SECRET_KEY", "threatzy-dev-secret-key")

    # ── Database ──────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{DEFAULT_SQLITE_DB_PATH.as_posix()}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # ── Redis (optional for MVP) ──────────────────────────────
    REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

    # ── RSA Key Paths ─────────────────────────────────────────
    KEYS_DIR = os.path.join(BASE_DIR, "keys")
    PRIVATE_KEY_PATH = os.path.join(KEYS_DIR, "private_key.pem")
    PUBLIC_KEY_PATH = os.path.join(KEYS_DIR, "public_key.pem")

    # ── Delta Output ──────────────────────────────────────────
    DATA_DIR = os.path.join(BASE_DIR, "data")
    DELTA_ADD_PATH = os.path.join(DATA_DIR, "delta_add.jsonl.gz")
    DELTA_REMOVE_PATH = os.path.join(DATA_DIR, "delta_remove.jsonl.gz")
    SIG_DIR = os.path.join(DATA_DIR, "signatures")

    # ── OSINT Feed URLs ───────────────────────────────────────
    FEEDS = {
        "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
        "spamhaus_dropv6": "https://www.spamhaus.org/drop/dropv6.txt",
        "spamhaus_edrop": "https://www.spamhaus.org/drop/edrop.txt",
        "urlhaus": "https://urlhaus.abuse.ch/downloads/csv_recent/",
        "threatfox": "https://threatfox-api.abuse.ch/api/v1/",
        "feodo_tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    }

    # ── Scoring Weights ───────────────────────────────────────
    SCORING = {
        "multi_source_weight": 20,       # Points per distinct source
        "multi_source_cap": 60,          # Max points from multi-source
        "severity_bonus": {
            "c2": 30,
            "malware_distribution": 20,
            "phishing": 15,
            "spam": 10,
            "unknown": 5,
        },
        "time_decay_days": 30,           # Days before decay starts
        "max_score": 100,
    }

    # ── OSINT API Keys ────────────────────────────────────────
    VIRUSTOTAL_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
    ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")

    # ── Rate Limiting ─────────────────────────────────────────
    RATELIMIT_DEFAULT = "60/minute"
    RATELIMIT_SEARCH = "10/minute"
    RATELIMIT_FEEDS = "30/minute"

    # ── Ingestion Schedule ────────────────────────────────────
    INGESTION_INTERVAL_HOURS = int(
        os.environ.get("INGESTION_INTERVAL_HOURS", "6")
    )
    FEED_REQUEST_TIMEOUT = 30            # seconds


class DevelopmentConfig(Config):
    DEBUG = True


class ProductionConfig(Config):
    DEBUG = False


config_by_name = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
}
