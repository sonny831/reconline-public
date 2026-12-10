"""Detect WordPress version and check for wp2shell vulnerability."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Dict, Iterable, Optional, Tuple

_WORDPRESS_RE = re.compile(r"\bWordPress\s+([0-9]+(?:\.[0-9]+){1,3})\b", re.I)
_VERSION_RE = re.compile(r"\b([0-9]+(?:\.[0-9]+){1,3})\b")
_WP_ASSET_RE = re.compile(r"/(wp-content|wp-includes)/")
_URL_BOUNDARY = ("\"", "'", "`", "(", "<", ">", " ", "\t", "\r", "\n")


@dataclass(frozen=True)
class VersionHint:
    """A detected WordPress version from a public source."""
    version: str
    source: str
    detail: str
    affected: bool


class _HomepageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.meta_generators = []

    def handle_starttag(self, tag: str, attrs: Iterable[Tuple[str, Optional[str]]]) -> None:
        values = {name.lower(): value for name, value in attrs if value is not None}
        if tag.lower() == "meta" and values.get("name", "").lower() == "generator":
            content = values.get("content")
            if content:
                self.meta_generators.append(content)


def _normalize_version(value: str) -> Optional[str]:
    """Extract and normalize a version string."""
    match = _VERSION_RE.search(value)
    return match.group(1) if match else None


def _parse_version(version: str) -> Optional[Tuple[int, int, int]]:
    """Parse version string into tuple of (major, minor, patch)."""
    normalized = _normalize_version(version)
    if not normalized:
        return None
    parts = [int(part) for part in normalized.split(".")]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def is_affected_version(version: str) -> bool:
    """Check if version is in wp2shell affected range.

    Affected ranges:
    - 6.9.0 to 6.9.4
    - 7.0.0 to 7.0.1
    """
    parsed = _parse_version(version)
    if parsed is None:
        return False
    return (6, 9, 0) <= parsed <= (6, 9, 4) or (7, 0, 0) <= parsed <= (7, 0, 1)


def version_status(version: str) -> str:
    """Get vulnerability status description for a version."""
    if is_affected_version(version):
        return "wp2shell affected range"
    return "not in wp2shell affected ranges"


def _version_from_generator(value: str) -> Optional[str]:
    """Extract version from generator URL format."""
    parsed = urllib.parse.urlparse(value)
    for version in urllib.parse.parse_qs(parsed.query).get("v", []):
        normalized = _normalize_version(version)
        if normalized:
            return normalized
    return _version_from_wordpress_text(value)


def _version_from_wordpress_text(value: str) -> Optional[str]:
    """Extract version from text containing 'WordPress X.Y.Z'."""
    match = _WORDPRESS_RE.search(value)
    return _normalize_version(match.group(1)) if match else None


def _registrable_domain(host: str) -> str:
    """Get registrable domain (last two labels) from hostname."""
    labels = host.lower().rsplit(":", 1)[0].split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host.lower()


def _same_origin_wp_segments(body: str, target_host: str) -> set:
    """Find wp-content/wp-includes references from target's own domain."""
    target_domain = _registrable_domain(target_host)
    found = set()
    for match in _WP_ASSET_RE.finditer(body):
        start = max((body.rfind(ch, 0, match.start()) for ch in _URL_BOUNDARY), default=-1)
        host = re.match(r"(?:https?:)?//([\w.\-]+)", body[start + 1 : match.start()])
        if host is None or _registrable_domain(host.group(1)) == target_domain:
            found.add(match.group(1))
    return found


def detect_wordpress_markers(
    response_text: str,
    target_host: str,
    rest_api_available: bool = False,
) -> Tuple[str, ...]:
    """Detect WordPress markers (wp-content, wp-includes, wp-json).

    Args:
        response_text: HTML body text
        target_host: Target hostname/domain
        rest_api_available: Whether REST API endpoint returned JSON

    Returns:
        Tuple of detected markers
    """
    markers = []

    segments = _same_origin_wp_segments(response_text, target_host)
    for segment in ("wp-content", "wp-includes"):
        if segment in segments:
            markers.append(segment)

    if rest_api_available:
        if "wp-json" not in markers:
            markers.append("wp-json")

    return tuple(markers)


def detect_version_hints(
    rest_api_response: Optional[Dict] = None,
    homepage_text: Optional[str] = None,
) -> Tuple[VersionHint, ...]:
    """Detect WordPress version from REST API and HTML.

    Args:
        rest_api_response: JSON response from /wp-json/ or /?rest_route=/
        homepage_text: HTML body of homepage

    Returns:
        Tuple of VersionHint objects
    """
    hints = []
    seen = set()

    def add(version: Optional[str], source: str, detail: str) -> None:
        if not version:
            return
        key = (version, source)
        if key in seen:
            return
        seen.add(key)
        hints.append(
            VersionHint(
                version=version,
                source=source,
                detail=detail,
                affected=is_affected_version(version),
            )
        )

    # Check REST API response
    if rest_api_response and isinstance(rest_api_response, dict):
        generator = rest_api_response.get("generator")
        if isinstance(generator, str):
            add(_version_from_generator(generator), "REST API generator", generator)

    # Check homepage meta tags
    if homepage_text:
        parser = _HomepageParser()
        parser.feed(homepage_text)
        for generator in parser.meta_generators:
            add(_version_from_wordpress_text(generator), "HTML generator meta", generator)

    return tuple(hints)
