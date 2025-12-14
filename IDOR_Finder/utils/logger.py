"""
Logging configuration for IDOR Finder
"""

import sys
from loguru import logger


class LoggerSetup:
    @staticmethod
    def setup(level: str = "INFO"):
        logger.remove()
        logger.add(
            sys.stderr,
            level=level,
            format="<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
                   "<level>{level}</level> | "
                   "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - "
                   "<level>{message}</level>",
        )
