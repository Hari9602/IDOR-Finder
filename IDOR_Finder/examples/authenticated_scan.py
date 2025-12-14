"""
Example script: Authenticated IDOR scan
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

    # Example authentication cookie
    session.set_cookie("session", "REPLACE_WITH_VALID_SESSION")

    detector = IDORDetector(
        session_manager=session,
        config=config,
    )

    vulnerabilities = await detector.scan(
        start_url="https://example.com",
        concurrency=5,
    )

    if not vulnerabilities:
        print("No IDOR vulnerabilities found.")
        return

    for index, vuln in enumerate(vulnerabilities, start=1):
        print(f"[{index}]")
        for key, value in vuln.items():
            print(f"{key}: {value}")
        print()


if __name__ == "__main__":
    asyncio.run(main())
