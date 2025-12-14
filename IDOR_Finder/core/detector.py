import asyncio
import random
import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from loguru import logger

from IDOR_Finder.auth.session_manager import SessionManager
from IDOR_Finder.core.discovery import RequestDiscoveryEngine
from IDOR_Finder.core.request_model import RequestTarget
from IDOR_Finder.core.ownership import OwnershipAnalyzer
from IDOR_Finder.utils.helpers import redact_sensitive


@dataclass
class Vulnerability:
    url: str
    parameter: str
    tested_value: str
    severity: str
    confidence: int
    evidence: str
    timestamp: float


class IDORDetector:
    def __init__(
        self,
        base_url: str,
        concurrency: int = 3,
        timeout: int = 15,
        auth_headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
    ):
        self.base_url = base_url
        self.concurrency = concurrency
        self.timeout = timeout
        self.session = SessionManager(
            headers=auth_headers or {},
            cookies=cookies or {},
            timeout=timeout,
        )
        self.findings: List[Vulnerability] = []
        self.ownership = OwnershipAnalyzer()

    async def scan(self, start_url: str) -> List[Vulnerability]:
        logger.info("Starting discovery crawl...")
        discovery = RequestDiscoveryEngine(start_url, self.session)
        requests = await discovery.discover(start_url)
        logger.info(f"Discovered {len(requests)} request candidates")

        sem = asyncio.Semaphore(self.concurrency)
        tasks = [self._analyze_request(rt, sem) for rt in requests]
        await asyncio.gather(*tasks, return_exceptions=True)

        await self.session.close()
        return self.findings

    async def _analyze_request(self, target: RequestTarget, sem: asyncio.Semaphore):
        async with sem:
            try:
                baseline_body, baseline_status = await self._send(target)
            except Exception:
                return

            for param, original in target.params.items():
                for mutated in self._mutate_value(original):
                    if mutated == original:
                        continue

                    mutated_target = RequestTarget(
                        method=target.method,
                        url=target.url,
                        params={**target.params, param: mutated},
                        source=target.source,
                    )

                    try:
                        body, status = await self._send(mutated_target)
                    except Exception:
                        continue

                    is_idor, confidence = self.ownership.analyze(
                        baseline_body,
                        body,
                        param,
                        original,
                        mutated,
                    )

                    if is_idor:
                        severity = self._severity(confidence)
                        vuln = Vulnerability(
                            url=target.url,
                            parameter=param,
                            tested_value=str(mutated),
                            severity=severity,
                            confidence=confidence,
                            evidence=redact_sensitive(body[:500]),
                            timestamp=time.time(),
                        )
                        self.findings.append(vuln)
                        logger.info(
                            f"[CANDIDATE] {severity.upper()} | {param}={mutated} | {target.url}"
                        )

    async def _send(self, target: RequestTarget):
        if target.method == "GET":
            return await self.session.get_text(
                target.url, params=target.params
            )
        else:
            return await self.session.post_text(
                target.url, data=target.params
            )

    def _mutate_value(self, value: str):
        mutations = set()

        if value.isdigit():
            base = int(value)
            for delta in (-3, -2, -1, 1, 2, 3):
                if base + delta > 0:
                    mutations.add(str(base + delta))
            for _ in range(4):
                mutations.add(str(random.randint(1, max(10, base * 5))))
        else:
            for _ in range(4):
                mutations.add(value[:-1] + random.choice("0123456789abcdef"))

        return list(mutations)

    def _severity(self, confidence: int) -> str:
        if confidence >= 5:
            return "high"
        if confidence >= 3:
            return "medium"
        return "low"
