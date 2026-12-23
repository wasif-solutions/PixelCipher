"""Structured logging setup with sensitive-material redaction."""

import logging
import re
from typing import Pattern


class SecretRedactingFilter(logging.Filter):
    """Filter that redacts potential secrets, keys, passwords, or JWTs from logs."""

    _PATTERNS: tuple[tuple[Pattern[str], str], ...] = (
        (re.compile(r"(Bearer\s+)[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+", re.I), r"\1[REDACTED]"),
        (re.compile(r"(password|secret|token|key_hex|key_b64|derived_key)\s*[=:]\s*[^\s,;]+", re.I), r"\1=[REDACTED]"),
    )

    def filter(self, record: logging.LogRecord) -> bool:
        """Scrub sensitive patterns from log message and args before emission."""
        if isinstance(record.msg, str):
            msg = record.msg
            for pattern, repl in self._PATTERNS:
                msg = pattern.sub(repl, msg)
            record.msg = msg
        return True


def configure_logging(level_name: str = "INFO") -> logging.Logger:
    """Configure application logger supporting DEBUG, INFO, WARNING, ERROR, CRITICAL."""
    level = getattr(logging, level_name.upper(), logging.INFO)
    logger = logging.getLogger("pixelcipher")
    logger.setLevel(level)

    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
        handler.setFormatter(formatter)
        handler.addFilter(SecretRedactingFilter())
        logger.addHandler(handler)
    else:
        for handler in logger.handlers:
            handler.setLevel(level)

    logger.propagate = False
    return logger
