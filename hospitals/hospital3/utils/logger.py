"""
utils/logger.py

Centralised logging utility. Every module in the project (central server,
each hospital node) uses this so all terminal output looks consistent and
timestamped, instead of every file inventing its own print() format.

Output format: [HH:MM:SS] [MODULE_NAME] message
"""

import logging


def get_logger(name: str) -> logging.Logger:
    """
    Returns a configured logger for the given module name.

    Usage in any other file:
        from utils.logger import get_logger
        logger = get_logger('Hospital-1')
        logger.info('Loaded 1500 records')
        # prints: [13:05:03] [Hospital-1] Loaded 1500 records
    """
    logger = logging.getLogger(name)

    # Guard against adding duplicate handlers if get_logger() is called
    # more than once for the same name (e.g. if multiple files import it).
    if not logger.handlers:
        logger.setLevel(logging.INFO)

        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            fmt='[%(asctime)s] [%(name)s] %(message)s',
            datefmt='%H:%M:%S'
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

        # Stops messages from also being printed a second time by
        # Python's default root logger.
        logger.propagate = False

    return logger
