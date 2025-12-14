"""
Discovery-first response analyzer for IDOR detection.
Ranks candidates instead of suppressing them.
"""

import re
from dataclasses import dataclass
from typing import Dict, Any, Tuple


@dataclass
class Response:
    url: str
    status_code: int
    body: str
    headers: Dict[str, Any]
    timestamp: float


class Analyzer:
    def __init__(self, similarity_threshold: float = 0.80):
        self.similarity_threshold = similarity_threshold

    def _tokenize(self, text: str) -> Dict[str, int]:
        tokens = re.findall(r"[A-Za-z0-9_]{3,}", text)
        freq: Dict[str, int] = {}
        for t in tokens:
            freq[t] = freq.get(t, 0) + 1
        return freq

    def _cosine_similarity(self, a: Dict[str, int], b: Dict[str, int]) -> float:
        if not a or not b:
            return 0.0
        common = set(a.keys()) & set(b.keys())
        num = sum(a[k] * b[k] for k in common)
        den1 = sum(v * v for v in a.values()) ** 0.5
        den2 = sum(v * v for v in b.values()) ** 0.5
        if den1 == 0 or den2 == 0:
            return 0.0
        return num / (den1 * den2)

    def _sensitive_markers(self, text: str) -> int:
        patterns = [
            r"\bemail\b",
            r"\busername\b",
            r"\baddress\b",
            r"\bphone\b",
            r"\border\b",
            r"\binvoice\b",
            r"\bamount\b",
            r"\bprice\b",
            r"\bid\b",
            r"\baccount\b",
        ]
        score = 0
        for p in patterns:
            if re.search(p, text, re.IGNORECASE):
                score += 1
        return score

    def analyze(self, baseline: Response, test: Response) -> Tuple[bool, Dict[str, Any]]:
        base_tokens = self._tokenize(baseline.body)
        test_tokens = self._tokenize(test.body)

        similarity = self._cosine_similarity(base_tokens, test_tokens)
        sensitive_delta = abs(
            self._sensitive_markers(test.body)
            - self._sensitive_markers(baseline.body)
        )

        status_change = int(test.status_code != baseline.status_code)
        length_delta = abs(len(test.body) - len(baseline.body))

        confidence = 0
        if similarity < self.similarity_threshold:
            confidence += 2
        if sensitive_delta > 0:
            confidence += 2
        if status_change:
            confidence += 1
        if length_delta > 50:
            confidence += 1

        is_candidate = confidence >= 1

        evidence = {
            "confidence_score": confidence,
            "content_similarity": similarity,
            "sensitive_delta": sensitive_delta,
            "status_change": bool(status_change),
            "length_delta": length_delta,
            "mode": "discovery",
        }

        return is_candidate, evidence
