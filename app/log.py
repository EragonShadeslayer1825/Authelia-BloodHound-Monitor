"""One JSON object per line. Log counts and error types, never secrets."""
import json
import logging
import os
import sys
from datetime import datetime, timezone


class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({"time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                           "level": record.levelname.lower(), "event": record.getMessage(),
                           **getattr(record, "data", {})})


logger = logging.getLogger("monitor")
if not logger.handlers:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)


def event(name: str, level: int = logging.INFO, **data) -> None:
    level_name = os.environ.get("LOG_LEVEL", "INFO").upper()
    logger.setLevel(level_name if level_name in ("DEBUG", "INFO", "WARNING", "ERROR") else "INFO")
    logger.log(level, name, extra={"data": data})
