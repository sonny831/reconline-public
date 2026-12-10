#!/usr/bin/env python3
"""Example usage of wordpress-vuln-checker as a library."""

from wordpress_vuln_checker import check_url, format_result

# Example 1: Simple check
print("=" * 70)
print("Example 1: Simple URL check")
print("=" * 70)

result = check_url("http://example.com")
print(format_result(result, verbose=True))

# Example 2: Multiple URLs
print("\n" + "=" * 70)
print("Example 2: Check multiple URLs")
print("=" * 70)

urls = [
    "https://site1.example.com",
    "https://site2.example.org",
]

for url in urls:
    try:
        result = check_url(url, timeout=10)
        print(f"\n{result.url}")
        print(f"  Vulnerable: {result.likely_vulnerable}")
        print(f"  WordPress: {result.wordpress_detected}")
        if result.versions_detected:
            print(f"  Versions: {', '.join(result.versions_detected)}")
    except Exception as e:
        print(f"\n{url}")
        print(f"  Error: {e}")

# Example 3: Detailed analysis
print("\n" + "=" * 70)
print("Example 3: Detailed analysis")
print("=" * 70)

result = check_url("http://example.com")

print(f"URL: {result.url}")
print(f"Reachable: {result.reachable}")
print(f"WordPress Detected: {result.wordpress_detected}")
print(f"Markers: {result.markers}")
print(f"Versions Found: {result.versions_detected}")
print(f"Batch Endpoint Status: {result.batch_endpoint_status}")
print(f"Route Confusion Detected: {result.route_confusion_detected}")
print(f"Has Affected Version: {result.has_affected_version}")
print(f"Likely Vulnerable: {result.likely_vulnerable}")

# Example 4: Using with proxy and custom timeout
print("\n" + "=" * 70)
print("Example 4: With proxy and custom timeout")
print("=" * 70)

result = check_url(
    "http://example.com",
    timeout=30,
    proxy="http://127.0.0.1:8080"
)
print(format_result(result))
