import json
import re
from typing import Any, Dict, Tuple

from IDOR_Finder.utils.helpers import calculate_similarity


ID_KEYS = {
    "id",
    "user_id",
    "userid",
    "account_id",
    "owner_id",
    "invoice_id",
    "order_id",
    "file_id",
    "object_id",
    "profile_id",
}

EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")


class OwnershipAnalyzer:
    """
    Ownership-aware response analyzer.

    Determines whether a mutated request likely accessed a different
    object's data even when response structure is similar.
    """

    def analyze(
        self,
        baseline_body: str,
        mutated_body: str,
        requested_param: str,
        requested_value: str,
        mutated_value: str,
    ) -> Tuple[bool, int]:
        """
        Returns (is_idor, confidence)
        """

        # Try JSON-first (most real IDORs)
        base_json = self._safe_json(baseline_body)
        mut_json = self._safe_json(mutated_body)

        if base_json is not None and mut_json is not None:
            return self._analyze_json(
                base_json,
                mut_json,
                requested_param,
                requested_value,
                mutated_value,
            )

        # Fallback: text / HTML comparison
        return self._analyze_text(
            baseline_body,
            mutated_body,
            requested_value,
            mutated_value,
        )

    def _analyze_json(
        self,
        base: Dict[str, Any],
        mutated: Dict[str, Any],
        param: str,
        original: str,
        mutated_value: str,
    ) -> Tuple[bool, int]:
        base_ids = self._extract_ids(base)
        mutated_ids = self._extract_ids(mutated)

        # Explicit object switch
        if mutated_value in map(str, mutated_ids.values()) and mutated_value not in map(
            str, base_ids.values()
        ):
            return True, 5

        # Owner change
        for k in ID_KEYS:
            if k in base_ids and k in mutated_ids:
                if str(base_ids[k]) != str(mutated_ids[k]):
                    return True, 4

        # Sensitive field appearance
        if self._contains_sensitive(mutated) and not self._contains_sensitive(base):
            return True, 4

        # Structural similarity but value difference
        similarity = calculate_similarity(json.dumps(base), json.dumps(mutated))
        if similarity > 0.9 and base != mutated:
            return True, 3

        return False, 0

    def _analyze_text(
        self,
        base: str,
        mutated: str,
        original: str,
        mutated_value: str,
    ) -> Tuple[bool, int]:
        if original in base and mutated_value in mutated and original != mutated_value:
            return True, 3

        sim = calculate_similarity(base, mutated)
        if sim > 0.9 and base != mutated:
            return True, 2

        return False, 0

    def _extract_ids(self, data: Dict[str, Any]) -> Dict[str, Any]:
        ids = {}
        for k, v in data.items():
            if isinstance(v, dict):
                ids.update(self._extract_ids(v))
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, dict):
                        ids.update(self._extract_ids(item))
            else:
                key = k.lower()
                if key in ID_KEYS:
                    ids[key] = v
        return ids

    def _contains_sensitive(self, data: Dict[str, Any]) -> bool:
        flat = json.dumps(data)
        if EMAIL_RE.search(flat):
            return True
        return False

    def _safe_json(self, body: str):
        try:
            return json.loads(body)
        except Exception:
            return None
