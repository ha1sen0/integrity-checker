import logging
from pathlib import Path

LOGGER_NAME = "integrity_checker"


def setup_logger(log_file):
    log_file = Path(log_file)
    log_file.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()

    handler = logging.FileHandler(log_file, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
    logger.addHandler(handler)

    return logger


def log_events(events, log_file):
    logger = setup_logger(log_file)

    try:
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
    finally:
        for handler in list(logger.handlers):
            handler.flush()
            logger.removeHandler(handler)
            handler.close()
