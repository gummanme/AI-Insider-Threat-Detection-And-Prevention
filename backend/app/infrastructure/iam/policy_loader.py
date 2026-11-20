"""Loads and hot-reloads the YAML policies."""
from __future__ import annotations

import threading
from pathlib import Path

import structlog
import yaml

from backend.app.domain.iam.policy import AuthzPolicy, ResponsePolicy

logger = structlog.get_logger("app.iam.policy_loader")

_PROJECT_ROOT = Path(__file__).resolve().parents[4]


def resolve(path: str) -> Path:
    p = Path(path)
    return p if p.is_absolute() else _PROJECT_ROOT / p


class PolicyStore:
    """Holds the active policies. `reload()` is atomic: a bad file never replaces a good one."""

    def __init__(self, response_path: str, authz_path: str) -> None:
        self.response_path = resolve(response_path)
        self.authz_path = resolve(authz_path)
        self._lock = threading.Lock()
        self.response: ResponsePolicy = self._load_response(self.response_path)
        self.authz: AuthzPolicy = self._load_authz(self.authz_path)

    @staticmethod
    def parse_response(text: str) -> ResponsePolicy:
        return ResponsePolicy.model_validate(yaml.safe_load(text))

    @classmethod
    def _load_response(cls, path: Path) -> ResponsePolicy:
        return cls.parse_response(path.read_text(encoding="utf-8"))

    @staticmethod
    def _load_authz(path: Path) -> AuthzPolicy:
        return AuthzPolicy.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))

    def response_yaml(self) -> str:
        return self.response_path.read_text(encoding="utf-8")

    def replace_response(self, text: str) -> ResponsePolicy:
        """Validate, write and activate a new response policy. Raises on invalid input."""
        policy = self.parse_response(text)
        with self._lock:
            self.response_path.write_text(text, encoding="utf-8")
            self.response = policy
        logger.info("response policy replaced", tiers=[t.name for t in policy.tiers])
        return policy

    def reload(self) -> None:
        with self._lock:
            self.response = self._load_response(self.response_path)
            self.authz = self._load_authz(self.authz_path)
        logger.info("policies reloaded")
