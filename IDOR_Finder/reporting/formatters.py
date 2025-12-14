"""
Output formatters for IDOR Finder reports
"""

import json
from typing import List, Dict, Any


def format_as_text(vulnerabilities: List[Dict[str, Any]]) -> str:
    lines = []

    for index, vuln in enumerate(vulnerabilities, start=1):
        lines.append(f"[{index}] IDOR Vulnerability")
        lines.append(f"URL            : {vuln.get('url')}")
        lines.append(f"Parameter      : {vuln.get('parameter')}")
        lines.append(f"Attempted Value: {vuln.get('attempted_value')}")
        lines.append(f"Severity       : {vuln.get('severity')}")
        lines.append(f"Description    : {vuln.get('description')}")
        lines.append(f"Timestamp      : {vuln.get('timestamp')}")
        lines.append("")

    return "\n".join(lines)


def format_as_json(vulnerabilities: List[Dict[str, Any]]) -> str:
    return json.dumps(vulnerabilities, indent=2)
