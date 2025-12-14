"""
Deprecated crawler module.

This file is intentionally kept as a minimal, safe stub to preserve
backward compatibility with older imports while the scanner now
operates in a request-centric discovery model.

All active discovery is handled by:
    IDOR_Finder.core.discovery.RequestDiscoveryEngine
"""

from typing import List


class Crawler:
    def __init__(self, *args, **kwargs):
        pass

    async def crawl(self, start_url: str) -> List[str]:
        """
        Legacy no-op crawl.

        Returns only the start URL to avoid breaking existing code paths.
        """
        return [start_url]
