from typing import List, Dict
import json
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


DEFAULT_JIRA_STATUS_MAPPING: Dict[str, str] = {
    "to do": "NEW",
    "open": "NEW",
    "backlog": "NEW",
    "in progress": "INVESTIGATING",
    "investigating": "INVESTIGATING",
    "under review": "INVESTIGATING",
    "escalated": "ESCALATED",
    "tier 2 escalation": "ESCALATED",
    "containment": "INVESTIGATING",
    "blocked": "ESCALATED",
    "resolved": "RESOLVED",
    "done": "RESOLVED",
    "closed": "CLOSED",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    PROJECT_NAME: str = "AttackTrace"
    PROJECT_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True

    # Security & Tokens
    SECRET_KEY: str = Field(
        default="attacktrace_insecure_dev_secret_key_change_in_production",
        description="JWT secret signing key"
    )
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480  # 8-hour analyst session

    # Database: SQLite default, PostgreSQL compatible
    DATABASE_URL: str = "sqlite:///./attacktrace.db"

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173"

    # Lab / Simulated Telemetry flag
    SIMULATION_MODE: bool = True

    # Live Atlassian Jira Cloud Integration (Read exclusively from environment)
    JIRA_BASE_URL: str = ""
    JIRA_USER_EMAIL: str = ""
    JIRA_API_TOKEN: str = ""
    JIRA_PROJECT_KEY: str = ""
    JIRA_WEBHOOK_SECRET: str = ""
    JIRA_STATUS_MAPPING: str = ""
    JIRA_ENABLE_BACKGROUND_SYNC: bool = False
    JIRA_SYNC_INTERVAL_SECONDS: int = 300

    # External Threat Intelligence Providers (Read exclusively from environment)
    OTX_ENABLED: bool = True
    OTX_API_KEY: str = ""
    OTX_BASE_URL: str = "https://otx.alienvault.com"
    ABUSEIPDB_ENABLED: bool = False
    ABUSEIPDB_API_KEY: str = ""
    URLHAUS_ENABLED: bool = False
    URLHAUS_AUTH_KEY: str = ""
    CISA_KEV_ENABLED: bool = True
    THREAT_INTEL_CACHE_TTL_HOURS: int = 24

    # Live Local Windows Host Telemetry Collector
    LIVE_TELEMETRY_ENABLED: bool = True
    LIVE_TELEMETRY_INTERVAL_SECONDS: int = 30

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def jira_status_map(self) -> Dict[str, str]:
        mapping = dict(DEFAULT_JIRA_STATUS_MAPPING)
        if self.JIRA_STATUS_MAPPING.strip():
            try:
                custom = json.loads(self.JIRA_STATUS_MAPPING)
                if isinstance(custom, dict):
                    for k, v in custom.items():
                        mapping[str(k).strip().lower()] = str(v).strip().upper()
            except json.JSONDecodeError:
                pass
        return mapping


settings = Settings()
