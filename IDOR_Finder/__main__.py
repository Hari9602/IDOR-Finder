import argparse
import asyncio

from IDOR_Finder.core.detector import IDORDetector


def main():
    parser = argparse.ArgumentParser(description="IDOR Finder - Advanced IDOR Scanner")
    parser.add_argument("--target", required=True, help="Target base URL")
    parser.add_argument("--concurrency", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--header", action="append", help="Custom header Key:Value")
    parser.add_argument("--cookie", action="append", help="Cookie Key=Value")

    args = parser.parse_args()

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

    detector = IDORDetector(
        base_url=args.target,
        concurrency=args.concurrency,
        timeout=args.timeout,
        auth_headers=headers,
        cookies=cookies,
    )

    print(
        "\nLEGAL NOTICE — USE RESPONSIBLY\n"
        "By running IDOR Finder you agree that you are authorized to test the target systems.\n"
        "Unauthorized scanning is illegal and may result in civil and criminal penalties.\n"
        "Always obtain explicit written permission before testing systems you do not own.\n"
        "IDOR Finder authors assume no liability for misuse.\n"
    )

    results = asyncio.run(detector.scan(args.target))

    if not results:
        print("No IDOR vulnerabilities found.")
        return

    for i, v in enumerate(results, 1):
        print("-" * 50)
        print(f"{i}. URL: {v.url}")
        print(f"   Parameter: {v.parameter}")
        print(f"   Tested Value: {v.tested_value}")
        print(f"   Severity: {v.severity}")
        print(f"   Confidence: {v.confidence}")


if __name__ == "__main__":
    main()
