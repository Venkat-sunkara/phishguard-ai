import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/
ROOT_DIR = BASE_DIR.parent  # workspace root

load_dotenv(ROOT_DIR / ".env")
load_dotenv(BASE_DIR / ".env")


class Config:
    """Application configuration loaded securely from environment variables."""

    ENV = os.getenv("FLASK_ENV", "development")
    DEBUG = os.getenv("FLASK_DEBUG", "0") == "1"

    SECRET_KEY = os.getenv("SECRET_KEY", "phishguard-dev-secret-change-in-production")
    JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "phishguard-jwt-dev-secret-change-in-production")
    JWT_EXPIRES_HOURS = int(os.getenv("JWT_EXPIRES_HOURS", "24"))

    # Database: Supports MySQL (mysql+pymysql://...) or SQLite fallback
    _raw_db_url = os.getenv("DATABASE_URL", "").strip()
    if not _raw_db_url:
        _default_db = (BASE_DIR / "phishguard.db").as_posix()
        _raw_db_url = f"sqlite:///{_default_db}"
    elif _raw_db_url.startswith("sqlite:///") and not os.path.isabs(_raw_db_url[len("sqlite:///"):]):
        rel_path = _raw_db_url[len("sqlite:///"):]
        _raw_db_url = f"sqlite:///{(BASE_DIR / rel_path).as_posix()}"

    SQLALCHEMY_DATABASE_URI = _raw_db_url
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        **({"pool_recycle": 280} if "mysql" in _raw_db_url else {}),
    }

    # CORS
    CORS_ORIGINS = [
        origin.strip()
        for origin in os.getenv(
            "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
        ).split(",")
        if origin.strip()
    ]

    # File upload & bulk processing
    MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "5"))
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024
    MAX_BULK_URLS = int(os.getenv("MAX_BULK_URLS", "500"))
    STORAGE_DIR = BASE_DIR / "storage"
    BULK_RESULTS_DIR = STORAGE_DIR / "bulk_results"

    # Rate limits
    RATELIMIT_DEFAULT = os.getenv("RATELIMIT_DEFAULT", "200 per hour")
    RATELIMIT_AUTH = os.getenv("RATELIMIT_AUTH", "20 per minute")
    RATELIMIT_SCAN = os.getenv("RATELIMIT_SCAN", "60 per minute")

    # Paths
    DATASETS_DIR = BASE_DIR / "datasets"
    MODELS_DIR = BASE_DIR / "trained_models"
    KB_DIR = BASE_DIR / "app" / "rag" / "knowledge_base"
    RAG_INDEX_DIR = BASE_DIR / "app" / "rag" / "index"

    # LLM settings (never exposed to frontend)
    LLM_PROVIDER = os.getenv("LLM_PROVIDER", "none").strip().lower()
    LLM_API_KEY = os.getenv("LLM_API_KEY", "").strip()
    LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini").strip()
    LLM_BASE_URL = os.getenv("LLM_BASE_URL", "").strip()
    LLM_TIMEOUT_SECONDS = int(os.getenv("LLM_TIMEOUT_SECONDS", "20"))

    # RAG settings
    RAG_TOP_K = int(os.getenv("RAG_TOP_K", "4"))
    RAG_CHUNK_SIZE = int(os.getenv("RAG_CHUNK_SIZE", "550"))
    RAG_CHUNK_OVERLAP = int(os.getenv("RAG_CHUNK_OVERLAP", "80"))

    # Optional demo user seed
    SEED_DEMO_USER = os.getenv("SEED_DEMO_USER", "1") == "1"
    DEMO_USER_EMAIL = os.getenv("DEMO_USER_EMAIL", "analyst@phishguard.ai")
    DEMO_USER_PASSWORD = os.getenv("DEMO_USER_PASSWORD", "PhishGuard@2026")

    @property
    def db_engine_name(self) -> str:
        if "mysql" in self.SQLALCHEMY_DATABASE_URI:
            return "MySQL"
        if "postgres" in self.SQLALCHEMY_DATABASE_URI:
            return "PostgreSQL"
        return "SQLite (MySQL-ready via DATABASE_URL)"


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    SQLALCHEMY_ENGINE_OPTIONS = {}
    SEED_DEMO_USER = False
    RATELIMIT_ENABLED = False
