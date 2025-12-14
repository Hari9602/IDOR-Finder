import argparse
import asyncio

from IDOR_Finder.core.detector import IDORDetector


def parse_args():
    parser = argparse.ArgumentParser(
        prog="idor-finder",
        description="Advanced IDOR Scanner (request-centric, ownership-aware)",
    )

    parser.add_argument(
        "--target",
        required=True,
        help="Base URL or specific endpoint to scan",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=3,
        help="Maximum concurrent requests (default: 3)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=15,
        help="Request timeout in seconds (default: 15)",
    )
    parser.add_argument(
        "--header",
        action="append",
        help="Custom header in the form Key:Value (can be used multiple times)",
    )
    parser.add_argument(
        "--cookie",
        action="append",
        help="Cookie in the form Key=Value (can be used multiple times)",
    )

    return parser.parse_args()


def main():
    args = parse_args()

    headers = {}
    if args.header:
        for h in args.header:
            if ":" in h:
                k, v = h.split(":", 1)
                headers[k.strip()] = v.strip()

    cookies = {}
    if args.cookie:
        for c in args.cookie:
            if "=" in c:
                k, v = c.split("=", 1)
                cookies[k.strip()] = v.strip()

    print(
        "\nLEGAL NOTICE — USE RESPONSIBLY\n"
        "By running IDOR Finder you agree that you are authorized to test the target systems.\n"
        "Unauthorized scanning is illegal and may result in civil and criminal penalties.\n"
        "Always obtain explicit written permission before testing systems you do not own.\n"
        "IDOR Finder authors assume no liability for misuse.\n"
    )

    detector = IDORDetector(
        base_url=args.target,
        concurrency=args.concurrency,
        timeout=args.timeout,
        auth_headers=headers,
        cookies=cookies,
    )

    results = asyncio.run(detector.scan(args.target))

    if not results:
        print("No IDOR vulnerabilities found.")
        return

    for i, v in enumerate(results, 1):
        print("-" * 60)
        print(f"{i}. URL: {v.url}")
        print(f"   Parameter: {v.parameter}")
        print(f"   Tested Value: {v.tested_value}")
        print(f"   Severity: {v.severity}")
        print(f"   Confidence: {v.confidence}")


if __name__ == "__main__":
    main()
