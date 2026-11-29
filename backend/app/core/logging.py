"""Centralized redacting logging filter and configuration for the backend gateway."""

import logging
import traceback
from typing import Any

from app.core.redaction import redact_mapping, redact_text, redact_value


class RedactingLogFilter(logging.Filter):
    """Logging filter that masks secrets in log messages, args, and exception text."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)

        if record.args:
            if isinstance(record.args, dict):
                record.args = redact_mapping(record.args)
            elif isinstance(record.args, tuple):
                record.args = tuple(redact_value(arg) for arg in record.args)
            else:
                record.args = redact_value(record.args)

        if record.exc_info and record.exc_info[1] is not None:
            formatted_tb = "".join(traceback.format_exception(*record.exc_info))
            record.exc_text = redact_text(formatted_tb)
            record.exc_info = None

        return True


def _attach_filter_once(target_logger: logging.Logger, log_filter: logging.Filter) -> None:
    if not any(isinstance(existing, RedactingLogFilter) for existing in target_logger.filters):
        target_logger.addFilter(log_filter)


def configure_logging(level: str = "INFO") -> None:
    """Configure root and ASGI server loggers with secret redaction enabled."""
    resolved_level = getattr(logging, level.upper(), logging.INFO)
    redacting_filter = RedactingLogFilter()

    root_logger = logging.getLogger()
    if not root_logger.handlers:
        logging.basicConfig(
            level=resolved_level,
            format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        )
    _attach_filter_once(root_logger, redacting_filter)
    for handler in root_logger.handlers:
        if not any(isinstance(f, RedactingLogFilter) for f in handler.filters):
            handler.addFilter(redacting_filter)

    for logger_name in ("uvicorn", "uvicorn.error", "uvicorn.access", "fastapi", "app"):
        _attach_filter_once(logging.getLogger(logger_name), redacting_filter)
