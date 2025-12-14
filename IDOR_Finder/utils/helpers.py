import hashlib
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse, urlunparse, parse_qs, urlencode


ID_LIKE_PATTERN = re.compile(r"^\d+$|^[0-9a-fA-F-]{6,}$")


def normalize_url(url: str) -> str:
    parsed = urlparse(url)
    scheme = parsed.scheme or "http"
    netloc = parsed.netloc
    path = parsed.path or "/"
    return urlunparse((scheme, netloc, path, "", parsed.query, ""))


def is_same_domain(url: str, base: str) -> bool:
    return urlparse(url).netloc == urlparse(base).netloc


def extract_parameters(url: str):
    parsed = urlparse(url)
    params = parse_qs(parsed.query)
    return {k: v[0] for k, v in params.items() if v}


def looks_like_id(value: str) -> bool:
    if value is None:
        return False
    return bool(ID_LIKE_PATTERN.match(str(value)))


def calculate_response_hash(body: str) -> str:
    if not body:
        return ""
    return hashlib.sha256(body.encode(errors="ignore")).hexdigest()


def calculate_similarity(a: str, b: str) -> float:
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()


def redact_sensitive(text: str) -> str:
    if not text:
        return text
    text = re.sub(r"\b\d{12,19}\b", "[REDACTED_NUMBER]", text)
    text = re.sub(r"Bearer\s+[A-Za-z0-9\-_\.]+", "Bearer [REDACTED]", text)
    return text
