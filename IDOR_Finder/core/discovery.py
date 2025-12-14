import asyncio
import json
import re
from typing import Dict, List, Set
from urllib.parse import urljoin, urlparse, parse_qs

from bs4 import BeautifulSoup

from IDOR_Finder.auth.session_manager import SessionManager
from IDOR_Finder.core.request_model import RequestTarget
from IDOR_Finder.utils.helpers import (
    extract_parameters,
    is_same_domain,
    looks_like_id,
    normalize_url,
)


API_PATH_HINTS = (
    "/api/",
    "/v1/",
    "/v2/",
    "/rest/",
    "/graphql",
)

JSON_ID_KEYS = re.compile(
    r"(id|user_id|userid|account_id|order_id|invoice_id|file_id|object_id)$",
    re.IGNORECASE,
)


class RequestDiscoveryEngine:
    """
    Request-centric discovery engine.
    Discovers concrete HTTP requests (GET/POST/JSON) suitable for IDOR testing.
    """

    def __init__(self, base_url: str, session: SessionManager):
        self.base_url = normalize_url(base_url)
        self.session = session
        self.seen: Set[str] = set()
        self.requests: List[RequestTarget] = []

    async def discover(self, start_url: str) -> List[RequestTarget]:
        queue = asyncio.Queue()
        await queue.put(start_url)

        while not queue.empty():
            url = await queue.get()
            url = normalize_url(url)

            if url in self.seen:
                continue
            self.seen.add(url)

            try:
                html, headers = await self.session.get_full(url)
            except Exception:
                continue

            self._discover_from_url(url)
            self._discover_from_headers(url, headers)
            self._discover_from_html(html, url, queue)
            self._discover_api_guesses(url)

        return self.requests

    def _discover_from_url(self, url: str):
        params = extract_parameters(url)
        id_params = {k: v for k, v in params.items() if looks_like_id(v)}
        if id_params:
            self._add_request("GET", url, id_params, source="url")

    def _discover_from_headers(self, url: str, headers: Dict[str, str]):
        for name, value in headers.items():
            if looks_like_id(value):
                self._add_request(
                    "GET",
                    url,
                    {f"HEADER:{name}": value},
                    source="header",
                )

    def _discover_from_html(self, html: str, current_url: str, queue: asyncio.Queue):
        soup = BeautifulSoup(html or "", "html.parser")

        for link in soup.find_all("a", href=True):
            href = link.get("href")
            full = urljoin(current_url, href)
            if is_same_domain(full, self.base_url):
                queue.put_nowait(full)
                self._discover_from_url(full)

        for form in soup.find_all("form"):
            action = form.get("action") or current_url
            method = (form.get("method") or "get").upper()
            full = urljoin(current_url, action)

            params = {}
            for inp in form.find_all("input"):
                name = inp.get("name")
                value = inp.get("value") or ""
                if name and looks_like_id(value):
                    params[name] = value

            if params:
                self._add_request(method, full, params, source="form")

        for script in soup.find_all("script"):
            if not script.string:
                continue
            self._discover_from_js(script.string, current_url)

    def _discover_from_js(self, script: str, base: str):
        for match in re.findall(r'["\'](/[^"\']+)["\']', script):
            full = urljoin(base, match)
            if is_same_domain(full, self.base_url):
                self._discover_from_url(full)

        for match in re.findall(r'fetch\(["\']([^"\']+)["\']', script):
            full = urljoin(base, match)
            if is_same_domain(full, self.base_url):
                self._add_request("GET", full, {}, source="js")

    def _discover_api_guesses(self, url: str):
        parsed = urlparse(url)
        base = f"{parsed.scheme}://{parsed.netloc}"

        for hint in API_PATH_HINTS:
            api_url = urljoin(base, hint)
            self._add_request("GET", api_url, {}, source="api-guess")

    def _add_request(self, method: str, url: str, params: Dict[str, str], source: str):
        key = f"{method}:{url}:{sorted(params.items())}"
        if key in self.seen:
            return
        self.seen.add(key)
        self.requests.append(
            RequestTarget(
                method=method,
                url=url,
                params=params,
                source=source,
            )
        )
