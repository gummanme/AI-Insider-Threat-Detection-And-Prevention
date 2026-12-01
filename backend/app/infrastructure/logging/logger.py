import logging
import sys
import structlog
from backend.app.config import settings

import re

# Phase D3.2: never write credentials to logs. Covers query strings (e.g. an old client still opening
# /ws?token=...), Authorization/Bearer values and JWT-shaped strings anywhere in a log line.
_SECRET_PATTERNS = [
    (re.compile(r"(?i)\b(token|ticket|access_token|refresh_token|claim_token|password|code|secret|recovery_code|enrollment_code|challenge)=([^&\s\"'\]]+)"),
     r"\1=[REDACTED]"),
    (re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=\-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)otpauth://\S+"), "otpauth://[REDACTED]"),          # D3.3: authenticator setup links
    (re.compile(r"eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}"), "[REDACTED_JWT]"),
]


def redact(text: str) -> str:
    for pattern, repl in _SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text


# Structured-log fields whose VALUE is always a credential (D3.3), whatever it looks like.
_SECRET_FIELDS = {"token", "ticket", "access_token", "refresh_token", "claim_token", "password", "secret",
                  "totp_code", "code", "recovery_code", "recovery_codes", "enrollment_code", "challenge", "otpauth_uri"}


def _redact_value(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if str(k).lower() in _SECRET_FIELDS else _redact_value(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(_redact_value(v) for v in value)
    return value


class RedactSecretsFilter(logging.Filter):
    """Rewrites each record before any handler formats it: plain messages (uvicorn) and structlog event dicts."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            if isinstance(record.msg, dict):
                record.msg = _redact_value(record.msg)
            else:
                message = record.getMessage()
                record.msg, record.args = redact(message), ()
        except Exception:   # never lose a log line because of redaction
            pass
        return True


def setup_logging():
    # Clear standard handlers to avoid duplicate formats
    root_logger = logging.getLogger()
    for handler in root_logger.handlers[:]:
        root_logger.removeHandler(handler)

    log_level = getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO)

    # Shared processors between standard library loggers and structlog
    shared_processors = [
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
    ]

    is_production = settings.ENV.lower() in ("production", "prod")

    if is_production:
        processors = shared_processors + [
            structlog.stdlib.filter_by_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.processors.JSONRenderer()
        ]
    else:
        processors = shared_processors + [
            structlog.stdlib.filter_by_level,
            structlog.stdlib.PositionalArgumentsFormatter(),
            structlog.dev.ConsoleRenderer(colors=True)
        ]

    structlog.configure(
        processors=processors,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    # Target stream for logs
    handler = logging.StreamHandler(sys.stdout)
    
    # Format standard logging messages through structlog formatter
    handler.setFormatter(
        structlog.stdlib.ProcessorFormatter(
            processor=structlog.processors.JSONRenderer() if is_production else structlog.dev.ConsoleRenderer(colors=True),
            foreign_pre_chain=shared_processors,
        )
    )

    handler.addFilter(RedactSecretsFilter())          # D3.2: credentials never reach the log output
    root_logger.addHandler(handler)
    root_logger.setLevel(log_level)

    # Reroute Uvicorn loggers to use the structured handlers
    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uvicorn_logger = logging.getLogger(logger_name)
        uvicorn_logger.handlers = [handler]
        uvicorn_logger.propagate = False
        uvicorn_logger.setLevel(log_level)

    # Initialize and report config
    logger = structlog.get_logger("app.bootstrap")
    logger.info("Structured logging initialized", env=settings.ENV, log_level=settings.LOG_LEVEL)
