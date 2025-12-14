import os
import threading
import yaml
from typing import Any, Dict

_DEFAULT_CONFIG = {
    "scanner": {
        "max_depth": 3,
        "max_requests": 500,
        "rate_limit_per_sec": 5,
        "safe_mode": True,
    },
    "logging": {
        "level": "INFO",
        "redact": True,
    },
}

_CONFIG_LOCK = threading.Lock()
_CONFIG_CACHE: Dict[str, Any] = {}
_CONFIG_PATHS = [
    os.path.join(os.getcwd(), "config.yaml"),
    os.path.join(os.path.dirname(__file__), "..", "..", "config.yaml"),
]


def _load_from_disk() -> Dict[str, Any]:
    for path in _CONFIG_PATHS:
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {}
                    return _merge_dicts(_DEFAULT_CONFIG, data)
            except Exception:
                continue
    return dict(_DEFAULT_CONFIG)


def _merge_dicts(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    result = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k] = _merge_dicts(result[k], v)
        else:
            result[k] = v
    return result


def get_config() -> Dict[str, Any]:
    global _CONFIG_CACHE
    with _CONFIG_LOCK:
        if not _CONFIG_CACHE:
            _CONFIG_CACHE = _load_from_disk()
        return _CONFIG_CACHE


def reset_config():
    global _CONFIG_CACHE
    with _CONFIG_LOCK:
        _CONFIG_CACHE = {}
