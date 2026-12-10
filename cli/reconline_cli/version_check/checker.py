"""Main vulnerability checker for WordPress wp2shell vulnerability."""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass
from typing import Optional, Tuple

from .http_client import HTTPClient, TargetError, has_route_confusion_markers, send_marker_probe
from .version_detector import detect_version_hints, detect_wordpress_markers, version_status


@dataclass(frozen=True)
class VulnerabilityCheck:
    """Result of a WordPress vulnerability assessment."""
    url: str
    reachable: bool
    wordpress_detected: bool
    markers: Tuple[str, ...]
    versions_detected: Tuple[str, ...]
    batch_endpoint_status: int
    route_confusion_detected: bool
    has_affected_version: bool
    likely_vulnerable: bool
    summary: str


def check_url(
    url: str,
    *,
    timeout: float = 15.0,
    proxy: Optional[str] = None,
) -> VulnerabilityCheck:
    """Check if a WordPress URL is vulnerable to wp2shell.

    Checks performed:
    1. Target reachability
    2. WordPress markers detection (wp-json, wp-content, wp-includes)
    3. Version detection from REST API and HTML meta tags
    4. Batch endpoint availability
    5. Route-confusion vulnerability pattern detection

    Args:
        url: Target URL to check
        timeout: Request timeout in seconds (default: 15)
        proxy: Optional HTTP proxy URL

    Returns:
        VulnerabilityCheck object with results
    """
    # Normalize URL
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    client = HTTPClient(url, timeout=timeout, proxy=proxy)

    # Test reachability and get homepage
    try:
        homepage = client.get("/")
    except TargetError as exc:
        return VulnerabilityCheck(
            url=url,
            reachable=False,
            wordpress_detected=False,
            markers=(),
            versions_detected=(),
            batch_endpoint_status=0,
            route_confusion_detected=False,
            has_affected_version=False,
            likely_vulnerable=False,
            summary=f"Target unreachable: {exc}",
        )

    # Extract target domain for marker detection
    target_host = urllib.parse.urlsplit(url).netloc

    # Detect WordPress markers
    rest_api_available = False
    rest_api_data = None

    for path in ("/wp-json/", "/?rest_route=/"):
        try:
            response = client.get(path)
            if response.status < 400:
                try:
                    rest_api_data = response.json()
                    rest_api_available = True
                    break
                except (ValueError, json.JSONDecodeError):
                    pass
        except TargetError:
            pass

    markers = detect_wordpress_markers(homepage.body, target_host, rest_api_available)
    wordpress_detected = len(markers) > 0

    # Detect versions
    version_hints = detect_version_hints(rest_api_data, homepage.body)
    versions_detected = tuple(hint.version for hint in version_hints)
    has_affected_version = any(hint.affected for hint in version_hints)

    # Test batch endpoint for route-confusion vulnerability
    try:
        probe = send_marker_probe(client)
        batch_status = probe.status
        route_confusion_detected = (batch_status == 207) and has_route_confusion_markers(probe)
    except TargetError:
        batch_status = 0
        route_confusion_detected = False

    # Determine vulnerability likelihood
    likely_vulnerable = (
        wordpress_detected and
        batch_status == 207 and
        (route_confusion_detected or has_affected_version)
    )

    # Build summary
    summary_parts = []
    if wordpress_detected:
        summary_parts.append(f"WordPress detected: {', '.join(markers)}")
    else:
        summary_parts.append("No WordPress markers found")

    if versions_detected:
        summary_parts.append(f"Versions: {', '.join(versions_detected)}")
        if has_affected_version:
            summary_parts.append("⚠️  Detected version in affected range!")
    else:
        summary_parts.append("No version hints found")

    if batch_status == 207:
        if route_confusion_detected:
            summary_parts.append("✓ Route-confusion vulnerability detected!")
        else:
            summary_parts.append("Batch endpoint available")
    else:
        summary_parts.append(f"Batch endpoint: HTTP {batch_status}")

    summary = " | ".join(summary_parts)

    return VulnerabilityCheck(
        url=url,
        reachable=True,
        wordpress_detected=wordpress_detected,
        markers=markers,
        versions_detected=versions_detected,
        batch_endpoint_status=batch_status,
        route_confusion_detected=route_confusion_detected,
        has_affected_version=has_affected_version,
        likely_vulnerable=likely_vulnerable,
        summary=summary,
    )


def format_result(result: VulnerabilityCheck, verbose: bool = False) -> str:
    """Format a vulnerability check result as a string.

    Args:
        result: VulnerabilityCheck object to format
        verbose: If True, include additional details

    Returns:
        Formatted string representation
    """
    lines = []
    status_icon = "🔴" if result.likely_vulnerable else "🟢"
    status_text = "LIKELY VULNERABLE" if result.likely_vulnerable else "Not Vulnerable"

    lines.append(f"{status_icon} {result.url}")
    lines.append(f"   Status: {status_text}")
    lines.append(f"   Reachable: {result.reachable}")
    lines.append(f"   WordPress detected: {result.wordpress_detected}")

    if result.markers:
        lines.append(f"   Markers: {', '.join(result.markers)}")

    if result.versions_detected:
        lines.append(f"   Versions found:")
        for version in result.versions_detected:
            status = version_status(version)
            lines.append(f"      - {version}: {status}")

    lines.append(f"   Batch endpoint: HTTP {result.batch_endpoint_status}")
    if result.route_confusion_detected:
        lines.append(f"   Route-confusion: ✓ DETECTED")

    if verbose:
        lines.append(f"   Summary: {result.summary}")

    return "\n".join(lines)
