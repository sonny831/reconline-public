#!/usr/bin/env python3
"""Command-line interface for WordPress vulnerability checker."""

import argparse
import sys
from pathlib import Path

from .checker import check_url, format_result


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="wordpress-vuln-checker",
        description="Check WordPress sites for wp2shell vulnerability (CVE-2026-XXXXX)",
    )

    parser.add_argument(
        "targets",
        nargs="*",
        help="URLs or hosts to check",
    )

    parser.add_argument(
        "-f", "--file",
        help="File containing URLs (one per line, # for comments)",
    )

    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Print detailed information",
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="Request timeout in seconds (default: 15)",
    )

    parser.add_argument(
        "--proxy",
        help="HTTP proxy URL (e.g., http://127.0.0.1:8080)",
    )

    args = parser.parse_args(argv)

    # Collect targets
    targets = list(args.targets) if args.targets else []

    if args.file:
        try:
            with open(args.file) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        targets.append(line)
        except FileNotFoundError:
            print(f"Error: File '{args.file}' not found", file=sys.stderr)
            return 1
        except IOError as e:
            print(f"Error reading file: {e}", file=sys.stderr)
            return 1

    if not targets:
        parser.print_help()
        return 1

    # Check each target
    vulnerable_count = 0
    checked_count = 0

    for target in targets:
        try:
            checked_count += 1
            result = check_url(target, timeout=args.timeout, proxy=args.proxy)
            print(format_result(result, verbose=args.verbose))
            if result.likely_vulnerable:
                vulnerable_count += 1
            print()  # Blank line between results
        except KeyboardInterrupt:
            print("\nInterrupted.", file=sys.stderr)
            return 130
        except Exception as e:
            print(f"❌ {target}: Error - {e}", file=sys.stderr)

    # Summary
    print("=" * 70)
    print(f"Checked: {checked_count} target(s)")
    print(f"Vulnerable: {vulnerable_count}")
    print("=" * 70)

    return 0


if __name__ == "__main__":
    sys.exit(main())
