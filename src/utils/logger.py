"""Centralized logging configuration using Loguru."""

import sys
from pathlib import Path
from loguru import logger

from src.config import settings, LOGS_DIR


def setup_logging() -> None:
    """Configure application-wide logging."""
    logger.remove()

    # Console output with color
    logger.add(
        sys.stdout,
        format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
               "<level>{level: <8}</level> | "
               "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> | "
               "<level>{message}</level>",
        level=settings.log_level,
        colorize=True,
    )

    # File output - general logs
    logger.add(
        LOGS_DIR / "ids_{time:YYYY-MM-DD}.log",
        rotation="1 day",
        retention="30 days",
        compression="gz",
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name}:{function}:{line} | {message}",
        level="DEBUG",
    )

    # File output - alerts only
    logger.add(
        LOGS_DIR / "alerts_{time:YYYY-MM-DD}.log",
        rotation="1 day",
        retention="90 days",
        compression="gz",
        format="{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {message}",
        level="WARNING",
        filter=lambda record: "alert" in record["extra"].get("category", ""),
    )


setup_logging()
