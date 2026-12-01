from functools import lru_cache
from typing import Any

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_INSECURE_SECRET_KEY = "insecure-default-secret-key"


class Settings(BaseSettings):
    PROJECT_NAME: str = "AI Insider Threat Detection System"
    ENV: str = "development"
    DEBUG: bool = False

    POSTGRES_USER: str = "insider_user"
    POSTGRES_PASSWORD: str = "supersecretpassword"
    POSTGRES_DB: str = "insider_threat"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    DATABASE_URL: str = "postgresql+asyncpg://insider_user:supersecretpassword@localhost:5432/insider_threat"

    SECRET_KEY: str = _INSECURE_SECRET_KEY
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    ALLOWED_ORIGINS: str | list[str] = "http://localhost:3000,http://localhost:5173"
    LOG_LEVEL: str = "INFO"
    API_V1_STR: str = "/api/v1"
    CERT_DATASET_PATH: str = r"C:\datas"
    # Legacy analyst accounts (/api/v1/auth). Off by default: accounts are created by an administrator
    # (scripts/manage_legacy_users.py). When on, new accounts always get the plain `user` role, which cannot read
    # threat, alert or analytics data until an administrator promotes it.
    ALLOW_SELF_REGISTRATION: bool = False
    # Failed sign-in / MFA attempts allowed per account (and per client address) within the window before further
    # attempts are refused with 429. Applies to employee, SOC and legacy analyst sign-in and to MFA codes.
    AUTH_MAX_FAILURES: int = 5
    AUTH_FAILURE_WINDOW_SECONDS: int = 900
    # Detection model (Phase B). Only 'shadow' (score and record what WOULD happen, never act) and 'off' exist;
    # there is no active mode, so automatic prevention cannot be switched on from configuration.
    DETECTION_MODE: str = "shadow"
    DETECTION_MODEL_MANIFEST: str = "models/deployed/if_nopsych-v1.manifest.json"
    DETECTION_MAX_BATCH: int = 5000
    # Incidents (Phase C3): an alert joins the employee's active incident if it falls within this many hours of
    # that incident's alerts; otherwise it opens a new incident.
    INCIDENT_GROUP_WINDOW_HOURS: float = 24.0
    # SOC WebSocket (Phase D3.2): ticket lifetime, time allowed for the auth message, session re-check interval.
    # Extra allowed browser origins for the live feed (comma separated) besides ALLOWED_ORIGINS and the API's own origin.
    SOC_WS_TICKET_SECONDS: int = 30
    SOC_WS_AUTH_TIMEOUT_SECONDS: float = 5.0
    SOC_WS_RECHECK_SECONDS: float = 30.0
    SOC_WS_EXTRA_ORIGINS: str = ""
    # SOC operator MFA (Phase D3.3). D3.3a adds the foundations only: SOC_MFA_REQUIRED is not enforced yet.
    # SOC_MFA_ENCRYPTION_KEY: AES-256-GCM key for TOTP secrets, "<id>:<base64url 32 bytes>". Environment only; separate
    # from SECRET_KEY; never in Git or the database. SOC_MFA_PREVIOUS_KEYS: older keys, comma separated, decrypt-only.
    SOC_MFA_REQUIRED: bool = False
    SOC_MFA_ENCRYPTION_KEY: str = ""
    SOC_MFA_PREVIOUS_KEYS: str = ""
    SOC_MFA_ISSUER: str = "AI-ITDPS SOC"
    SOC_MFA_CHALLENGE_SECONDS: int = 300          # password accepted -> code must follow within this time
    SOC_MFA_CHALLENGE_MAX_ATTEMPTS: int = 5       # wrong codes allowed per challenge
    SOC_MFA_PENDING_SECONDS: int = 600            # enrollment started -> must be confirmed within this time
    SOC_MFA_ENROLLMENT_HOURS: int = 24            # admin-issued enrollment code lifetime
    SOC_MFA_RECOVERY_CODES: int = 10
    SOC_SESSION_MAX_HOURS: float = 12.0           # absolute SOC session lifetime (enforced from D3.3b)

    # --- IAM / automated prevention layer ---
    REDIS_URL: str = "redis://localhost:6379/0"
    IAM_ENABLED: bool = True
    IAM_FAKE_REDIS: bool = False                 # in-process Redis stand-in for running without Docker
    ALERT_STREAM_ENABLED: bool = False           # also consume model output from Redis stream "alerts.in"
    ENFORCEMENT_ADAPTER: str = "mock"          # mock | keycloak | azure_ad | edr | proxy
    RESPONSE_POLICY_PATH: str = "backend/app/policies/response_policy.yaml"
    AUTHZ_POLICY_PATH: str = "backend/app/policies/authz_policy.yaml"
    IAM_ACCESS_TOKEN_MINUTES: int = 15
    IAM_REFRESH_TOKEN_HOURS: int = 12
    LOGIN_APPROVAL_TTL_SECONDS: int = 600
    SUSPEND_CONFIRM_TTL_SECONDS: int = 900
    RISK_HALF_LIFE_HOURS: float = 24.0
    SERVICE_API_KEY: str = "dev-service-key-change-me"   # model ingestion + simulated apps
    IAM_DEMO_ENDPOINTS: bool = True                      # exposes /iam/dev/* helpers (dev only)
    SOC_DEMO_AUTOLOGIN: bool = False                     # one-click SOC sign-in without a password (demos only)
    CERT_ANSWERS_PATH: str = "datasets/iam/answers"
    SOC_SEED_PASSWORD: str = "ChangeMe-Soc-2024!"
    ORG_SEED_PASSWORD: str = "ChangeMe-Org-2024!"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_allowed_origins(cls, value: Any):
        if value is None:
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("DETECTION_MODE")
    @classmethod
    def detection_mode_is_shadow_or_off(cls, value: str) -> str:
        v = (value or "").strip().lower()
        if v not in ("shadow", "off"):
            raise ValueError("DETECTION_MODE must be 'shadow' or 'off'; an active (enforcing) mode is not implemented")
        return v

    @model_validator(mode="after")
    def validate_soc_mfa_key(self) -> "Settings":
        """A configured MFA key must be well formed and independent of SECRET_KEY (checked without logging it)."""
        if self.SOC_MFA_ENCRYPTION_KEY or self.SOC_MFA_PREVIOUS_KEYS:
            from backend.app.infrastructure.security.mfa_crypto import MfaCryptoError, MfaKeyring
            try:
                MfaKeyring(self.SOC_MFA_ENCRYPTION_KEY, self.SOC_MFA_PREVIOUS_KEYS, secret_key=self.SECRET_KEY)
            except MfaCryptoError as exc:
                raise ValueError(f"SOC_MFA_ENCRYPTION_KEY / SOC_MFA_PREVIOUS_KEYS: {exc}") from None
        return self

    @model_validator(mode="after")
    def validate_production_settings(self) -> "Settings":
        """
        Enforce security requirements when running in production.
        Prevents deployment with insecure default values.
        """
        if self.ENV.lower() in ("production", "prod"):
            if self.SECRET_KEY == _INSECURE_SECRET_KEY:
                raise ValueError(
                    "SECRET_KEY must be changed from the insecure default before running in production. "
                    "Generate a strong key with: python -c \"import secrets; print(secrets.token_hex(64))\""
                )
            if "CHANGE_ME" in self.DATABASE_URL:
                raise ValueError(
                    "DATABASE_URL must be set to a real connection string before running in production."
                )
            if self.DEBUG:
                raise ValueError(
                    "DEBUG must be False in production environments."
                )
            # IAM layer: never ship the demo shared secrets/passwords
            for name, default in (("SERVICE_API_KEY", "dev-service-key-change-me"),
                                  ("SOC_SEED_PASSWORD", "ChangeMe-Soc-2024!"),
                                  ("ORG_SEED_PASSWORD", "ChangeMe-Org-2024!")):
                if getattr(self, name) == default:
                    raise ValueError(f"{name} must be changed from its demo default in production.")
            if self.IAM_DEMO_ENDPOINTS or self.IAM_FAKE_REDIS or self.SOC_DEMO_AUTOLOGIN:
                raise ValueError("IAM_DEMO_ENDPOINTS, IAM_FAKE_REDIS and SOC_DEMO_AUTOLOGIN must be false in production.")
            if not self.SOC_MFA_ENCRYPTION_KEY:
                raise ValueError("SOC_MFA_ENCRYPTION_KEY must be set in production (SOC operator MFA).")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
