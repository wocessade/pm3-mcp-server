"""Custom exception hierarchy for PM3 MCP Server."""

from __future__ import annotations

from typing import Any, Optional


class PM3Error(Exception):
    """Base error for all PM3 MCP failures."""

    code: str = "PM3Error"

    def __init__(
        self,
        message: str,
        *,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "type": self.code,
            "message": self.message,
        }
        payload.update(self.details)
        return payload


class ValidationError(PM3Error):
    """Parameter validation failed before subprocess."""

    code = "ValidationError"


class ConfigError(PM3Error):
    """Missing or invalid configuration (exe path, cwd, port)."""

    code = "ConfigError"


class PM3DeviceError(PM3Error):
    """Port / process / lock / timeout failures."""

    code = "PM3DeviceError"


class PM3AuthError(PM3Error):
    """Authentication failed for a sector."""

    code = "PM3AuthError"

    def __init__(
        self,
        message: str,
        *,
        sector: Optional[int] = None,
        tried_keys: Optional[list[str]] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        merged = dict(details or {})
        if sector is not None:
            merged["sector"] = sector
        if tried_keys is not None:
            merged["tried_keys"] = tried_keys
        super().__init__(message, details=merged)


class PM3WriteError(PM3Error):
    """A single write method failed (expected vs actual)."""

    code = "PM3WriteError"

    def __init__(
        self,
        message: str,
        *,
        expected: Optional[str] = None,
        actual: Optional[str] = None,
        method: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        merged = dict(details or {})
        if expected is not None:
            merged["expected"] = expected
        if actual is not None:
            merged["actual"] = actual
        if method is not None:
            merged["method"] = method
        super().__init__(message, details=merged)


class PM3MagicWriteFallback(PM3Error):
    """All write methods exhausted."""

    code = "PM3MagicWriteFallback"

    def __init__(
        self,
        message: str,
        *,
        attempts: Optional[list[dict[str, Any]]] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> None:
        merged = dict(details or {})
        if attempts is not None:
            merged["attempts"] = attempts
        super().__init__(message, details=merged)
