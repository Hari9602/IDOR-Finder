"""
Discovery-first reporter.
Never suppresses findings. Aggregates and outputs all candidates.
"""

import json
import time
from typing import List, Dict, Any


class Reporter:
    def __init__(self):
        self.vulnerabilities: List[Dict[str, Any]] = []

    def add_vulnerability(self, vuln) -> None:
        record = {
            "url": vuln.url,
            "parameter": vuln.parameter_name,
            "tested_value": vuln.tested_value,
            "severity": vuln.severity,
            "evidence": vuln.evidence,
            "description": vuln.description,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        self.vulnerabilities.append(record)

    def to_json(self) -> str:
        return json.dumps(self.vulnerabilities, indent=2)

    def clear(self) -> None:
        self.vulnerabilities.clear()
