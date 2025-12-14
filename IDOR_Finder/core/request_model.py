from dataclasses import dataclass
from typing import Dict


@dataclass
class RequestTarget:
    """
    Represents a concrete HTTP request candidate for IDOR testing.
    This is the central unit passed from discovery → detector.
    """

    method: str
    url: str
    params: Dict[str, str]
    source: str  # url | form | link | js | api-guess | header
