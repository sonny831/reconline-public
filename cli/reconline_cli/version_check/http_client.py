"""HTTP client for WordPress vulnerability checking."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional


from ..processes import check_cancelled


class TargetError(Exception):
    """The target could not be reached."""


@dataclass
class Response:
    """HTTP response data."""
    status: int
    elapsed: float
    body: str

    def json(self) -> Any:
        """Parse body as JSON."""
        return json.loads(self.body)


class HTTPClient:
    """Minimal HTTP client for WordPress checks."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 15.0,
        proxy: Optional[str] = None,
        user_agent: str = "WordPress-Vuln-Checker/1.0",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.user_agent = user_agent
        handlers = [urllib.request.ProxyHandler({"http": proxy, "https": proxy})] if proxy else []
        self._opener = urllib.request.build_opener(*handlers)

    def get(self, path: str) -> Response:
        """Make a GET request."""
        url = self.base_url + (path if path.startswith("/") else f"/{path}")
        request = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": self.user_agent},
        )
        check_cancelled()
        start = time.monotonic()
        try:
            resp = self._opener.open(request, timeout=self.timeout)
            status, body = resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read().decode("utf-8", "replace")
        except OSError as exc:
            reason = getattr(exc, "reason", exc)
            raise TargetError(f"cannot reach {url}: {reason}") from None
        return Response(status, time.monotonic() - start, body)

    def post(self, path: str, payload: dict) -> Response:
        """Make a POST request with JSON payload."""
        url = self.base_url + (path if path.startswith("/") else f"/{path}")
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode(),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "User-Agent": self.user_agent,
            },
        )
        check_cancelled()
        start = time.monotonic()
        try:
            resp = self._opener.open(request, timeout=self.timeout)
            status, body = resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read().decode("utf-8", "replace")
        except OSError as exc:
            reason = getattr(exc, "reason", exc)
            raise TargetError(f"cannot reach {url}: {reason}") from None
        return Response(status, time.monotonic() - start, body)

    def batch_request(self, requests_list: list) -> Response:
        """Send a batch request to /batch/v1."""
        endpoint = f"{self.base_url}/?rest_route=/batch/v1"
        payload = {"requests": requests_list}
        request = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode(),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "User-Agent": self.user_agent,
            },
        )
        check_cancelled()
        start = time.monotonic()
        try:
            resp = self._opener.open(request, timeout=self.timeout)
            status, body = resp.status, resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            status, body = exc.code, exc.read().decode("utf-8", "replace")
        except OSError as exc:
            reason = getattr(exc, "reason", exc)
            raise TargetError(f"cannot reach {endpoint}: {reason}") from None
        return Response(status, time.monotonic() - start, body)


# Marker codes indicating route-confusion vulnerability
_BATCH_MARKER_CODES = ("parse_path_failed", "block_cannot_read", "rest_batch_not_allowed")


def extract_batch_markers(response: Response) -> tuple:
    """Extract batch marker codes from response body."""
    try:
        body = response.json()
    except (ValueError, json.JSONDecodeError):
        return ()

    found = []

    def walk(value) -> None:
        if isinstance(value, dict):
            code = value.get("code")
            if code in _BATCH_MARKER_CODES and code not in found:
                found.append(code)
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(body)
    return tuple(found)


def has_route_confusion_markers(response: Response) -> bool:
    """Check if response shows route-confusion vulnerability pattern."""
    markers = extract_batch_markers(response)
    return all(code in markers for code in _BATCH_MARKER_CODES)


def send_marker_probe(client: HTTPClient) -> Response:
    """Send benign batch request to detect route-confusion vulnerability."""
    requests_list = [
        {"method": "POST", "path": "///"},  # Malformed path triggers parse_path_failed
        {"method": "POST", "path": "/wp/v2/posts"},
        {"method": "POST", "path": "/wp/v2/block-renderer/core/archives"},
        {"method": "POST", "path": "/batch/v1", "body": {"requests": []}},
    ]
    return client.batch_request(requests_list)
