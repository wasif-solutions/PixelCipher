"""Domain exceptions mapped cleanly to SRS HTTP status codes and messages."""

from typing import Any, Optional


class PixelCipherError(Exception):
    """Base application exception carrying HTTP status, code, and safe message."""

    def __init__(
        self,
        message: str,
        status_code: int = 400,
        code: str = "bad_request",
        details: Optional[Any] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details
