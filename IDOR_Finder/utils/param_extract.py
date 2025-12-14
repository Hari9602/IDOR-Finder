from typing import List, Dict
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from IDOR_Finder.core.request_model import RequestTarget


def extract_forms(html: str, base_url: str) -> List[RequestTarget]:
    """
    Extracts all HTML forms as concrete request targets.
    This is critical for IDOR discovery on POST-based endpoints.
    """
    soup = BeautifulSoup(html, "lxml")
    requests: List[RequestTarget] = []

    for form in soup.find_all("form"):
        action = form.get("action", "").strip()
        method = form.get("method", "GET").upper()

        if not action:
            action = base_url

        target_url = urljoin(base_url, action)
        params: Dict[str, str] = {}

        for field in form.find_all(["input", "select", "textarea"]):
            name = field.get("name")
            if not name:
                continue

            value = field.get("value", "1")
            params[name] = value

        if params:
            requests.append(
                RequestTarget(
                    method=method,
                    url=target_url,
                    params=params,
                    source="form",
                )
            )

    return requests
