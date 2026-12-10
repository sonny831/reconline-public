"""WordPress wp2shell vulnerability checker."""

__version__ = "1.0.0"
__author__ = "Security Research"

from .checker import VulnerabilityCheck, check_url, format_result

__all__ = [
    "VulnerabilityCheck",
    "check_url",
    "format_result",
]
