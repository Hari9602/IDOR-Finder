import aiohttp
from typing import Dict, Optional, Tuple


class SessionManager:
    def __init__(
        self,
        headers: Optional[Dict[str, str]] = None,
        cookies: Optional[Dict[str, str]] = None,
        timeout: int = 15,
    ):
        self.headers = headers or {}
        self.cookies = cookies or {}
        self.timeout = timeout
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            timeout = aiohttp.ClientTimeout(total=self.timeout)
            self._session = aiohttp.ClientSession(
                timeout=timeout,
                headers=self.headers,
                cookies=self.cookies,
                raise_for_status=False,
            )
        return self._session

    async def get_text(self, url: str, params: Optional[Dict[str, str]] = None) -> Tuple[str, int]:
        session = await self._get_session()
        async with session.get(url, params=params, allow_redirects=True) as response:
            text = await response.text(errors="ignore")
            return text, response.status

    async def post_text(
        self,
        url: str,
        data: Optional[Dict[str, str]] = None,
        json_data: Optional[Dict] = None,
    ) -> Tuple[str, int]:
        session = await self._get_session()
        async with session.post(
            url,
            data=data,
            json=json_data,
            allow_redirects=True,
        ) as response:
            text = await response.text(errors="ignore")
            return text, response.status

    async def get_full(self, url: str):
        session = await self._get_session()
        async with session.get(url, allow_redirects=True) as response:
            text = await response.text(errors="ignore")
            headers = dict(response.headers)
            return text, headers

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None
