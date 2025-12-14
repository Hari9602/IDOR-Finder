"""
Discovery-first traversal strategies for IDOR scanning.
Aggressive by design: generate many candidate object references.
"""

import base64
import uuid
from typing import Iterable, List


class TraversalStrategy:
    def generate_values(self, original: str) -> Iterable[str]:
        raise NotImplementedError


class SequentialTraversal(TraversalStrategy):
    """
    Numeric ID traversal: 1,2,3… and nearby offsets
    """

    def __init__(self, range_size: int = 100):
        self.range_size = range_size

    def generate_values(self, original: str) -> Iterable[str]:
        try:
            base = int(original)
        except ValueError:
            return []

        values = set()

        for i in range(1, self.range_size + 1):
            values.add(str(i))
            values.add(str(base + i))
            if base - i > 0:
                values.add(str(base - i))

        return list(values)


class HeuristicTraversal(TraversalStrategy):
    """
    Non-numeric traversal:
    - UUID guesses
    - Base64 decode/encode attempts
    - Common object IDs
    """

    COMMON_IDS = [
        "1",
        "2",
        "3",
        "10",
        "100",
        "999",
        "admin",
        "test",
        "guest",
    ]

    def generate_values(self, original: str) -> Iterable[str]:
        values: List[str] = []

        # Common guesses
        values.extend(self.COMMON_IDS)

        # UUID attempts
        try:
            _ = uuid.UUID(original)
            for _ in range(5):
                values.append(str(uuid.uuid4()))
        except Exception:
            pass

        # Base64 decode / re-encode attempts
        try:
            decoded = base64.b64decode(original).decode(errors="ignore")
            if decoded and decoded != original:
                values.append(decoded)
                values.append(
                    base64.b64encode(decoded.encode()).decode()
                )
        except Exception:
            pass

        return list(set(values))
