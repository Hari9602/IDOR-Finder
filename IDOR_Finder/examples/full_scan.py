"""
Example script: Full IDOR scan with higher concurrency
"""

import asyncio

from IDOR_Finder.auth.session_manager import SessionManager
from IDOR_Finder.core.detector import IDORDetector
from IDOR_Finder.utils.config import get_config
from IDOR_Finder.utils.logger import LoggerSetup


async def main():
    LoggerSetup.setup(level="INFO")

    config = get_config()
    session = SessionManager()

    detector = IDORDetector(
        session_manager=session,
        config=config,
    )

    vulnerabilities = await detector.scan(
        start_url="https://example.com",
        concurrency=10,
    )

    print(f"Total vulnerabilities found: {len(vulnerabilities)}")

    for index, vuln in enumerate(vulnerabilities, start=1):
        print(f"[{index}]")
        for key, value in vuln.items():
            print(f"{key}: {value}")
        print()


if __name__ == "__main__":
    asyncio.run(main())
