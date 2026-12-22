
import logging
from pathlib import Path


LOG_FILE = Path(__file__).resolve().parents[1] / "logs" / "security.log"


def setup_logger():
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("SentinelFIM")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        handler = logging.FileHandler(
            LOG_FILE,
            encoding="utf-8"
        )

        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s"
        )

        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


def log_events(events):
    logger = setup_logger()

    for event in events:
        message = (
            f"{event['event']} | "
            f"File: {event['file']} | "
            f"Severity: {event['severity']}"
        )

        if event["severity"] == "HIGH":
            logger.warning(message)
        else:
            logger.info(message)
