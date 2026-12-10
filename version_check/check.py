#!/usr/bin/env python3
"""WordPress vulnerability checker - standalone version."""

import sys
from wordpress_vuln_checker.cli import main

if __name__ == "__main__":
    sys.exit(main())
