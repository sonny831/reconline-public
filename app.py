from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from threading import BoundedSemaphore, Lock
from urllib.parse import urlsplit, urlunsplit

from flask import Flask, jsonify, render_template, request
from version_check import check_url as check_wordpress_url

BASE_DIR = Path(__file__).resolve().parent
app = Flask(__name__)
SCAN_LOG_FILE = BASE_DIR / "scan_log.json"
QUEUE_STATE_FILE = BASE_DIR / "queue_state.json"
WORDPRESS_QUEUE_STATE_FILE = BASE_DIR / "wordpress_queue_state.json"
TARGET_CLASSES_FILE = BASE_DIR / "target_classes.json"
SECURITY_GUIDE_FILE = BASE_DIR / "docs" / "server-attack-compatibility.md"
DEFAULT_BACKUP_DIR = Path.home() / ".local" / "share" / "reconline" / "backups"
BACKUP_DIR = Path(os.environ.get("RECONLINE_BACKUP_DIR", DEFAULT_BACKUP_DIR)).expanduser()
DEFAULT_ARCHIVE_DB_FILE = BACKUP_DIR / "archive.sqlite3"
ARCHIVE_DB_FILE = Path(
    os.environ.get("RECONLINE_ARCHIVE_DB", DEFAULT_ARCHIVE_DB_FILE)
).expanduser()
MIN_STORAGE_RESERVE_BYTES = 512 * 1024 * 1024
LOG_LOCK = Lock()
QUEUE_LOCK = Lock()
WORDPRESS_QUEUE_LOCK = Lock()
TARGET_CLASSES_LOCK = Lock()
DEFAULT_TARGET_CLASS_ID = "avail"
ANALYSIS_VERSION = 10
MAX_ACTIVE_TARGETS = 8
TOOLS_PER_TARGET = 8
COMPONENT_VERSION_WORKERS = 6
MAX_COMPONENT_VERSION_LOOKUPS = 100
MAX_COMPONENT_VERSION_GLOBAL = 12
MAX_SEARCHSPLOIT_LOOKUPS = 25
SEARCHSPLOIT_WORKERS = 4
SCAN_SEMAPHORE = BoundedSemaphore(MAX_ACTIVE_TARGETS)
COMPONENT_VERSION_SEMAPHORE = BoundedSemaphore(MAX_COMPONENT_VERSION_GLOBAL)
SEARCHSPLOIT_SEMAPHORE = BoundedSemaphore(SEARCHSPLOIT_WORKERS)
PROJECTDISCOVERY_HTTPX = os.environ.get("RECONLINE_HTTPX_BINARY") or shutil.which("httpx-toolkit") or "httpx-toolkit"
WPPROBE = (
    os.environ.get("RECONLINE_WPPROBE_BINARY")
    or shutil.which("wpprobe")
    or str(Path.home() / ".local" / "bin" / "wpprobe")
)
WPPROBE_MODE = os.environ.get("RECONLINE_WPPROBE_MODE", "stealthy").strip().lower()
if WPPROBE_MODE not in {"stealthy", "bruteforce", "hybrid"}:
    WPPROBE_MODE = "stealthy"

TOOL_SUCCESS_EXIT_CODES = {
    "wordpress": {0},
    # cURL 63 means the response exceeded our deliberate 750 KB ceiling. The
    # bounded body already received is still valid discovery evidence and this
    # safety cap should not turn an otherwise complete scan into a tool error.
    "wordpress_homepage": {0, 63},
}
OPTIONAL_ENDPOINT_TOOLS = {
    "wordpress_readme", "wordpress_feed", "wordpress_api", "wordpress_login",
    "wordpress_opml", "xmlrpc", "robots",
}

AFFECTED_WORDPRESS_RANGES = (("6.9.0", "6.9.4"), ("7.0.0", "7.0.1"))
MANUAL_REVIEW_STATUSES = {"unchecked", "not_vulnerable", "vulnerable"}
VULNERABLE_PLUGINS = {
    "kubio": {"name": "Kubio AI Page Builder", "vulnerable_through": "2.5.1", "cves": []},
    "depicter": {"name": "Depicter Slider", "vulnerable_through": "3.6.1", "cves": []},
    "funnelkit-automations": {"name": "FunnelKit Automations", "vulnerable_through": "3.5.3", "cves": []},
    "suretriggers": {"name": "OttoKit (formerly SureTriggers)", "vulnerable_through": "1.0.82", "cves": []},
    "really-simple-ssl": {"name": "Really Simple Security", "affected_from": "9.0.0", "vulnerable_through": "9.1.1.1", "cves": ["CVE-2024-10924"]},
    "wp-file-manager": {"name": "WP File Manager", "vulnerable_through": "6.8", "cves": ["CVE-2020-25213"]},
    "backup-backup": {"name": "Backup Migration", "vulnerable_through": "1.3.7", "cves": ["CVE-2023-6553"]},
    "contact-form-7": {"name": "Contact Form 7", "vulnerable_through": "5.3.1", "cves": ["CVE-2020-35489"]},
    "revslider": {"name": "Slider Revolution", "vulnerable_through": "4.1.4", "cves": ["CVE-2014-9734"]},
    "elementor": {"name": "Elementor Website Builder", "affected_from": "3.3.0", "vulnerable_through": "3.18.1", "cves": ["CVE-2023-48777"]},
}
VULNERABLE_THEMES = {
    "divi": {"name": "Divi", "cves": ["CVE-2014-9734", "CVE-2015-1579"]},
}
# httpx -tech-detect uses ProjectDiscovery's WappalyzerGo fingerprints. Only
# edge products are promoted here: detecting a generic hosting platform or a
# third-party JavaScript CDN is not enough to call the target shielded.
WAPPALYZER_EDGE_TECHNOLOGIES = {
    "akamai": {"provider": "Akamai", "cdn": True, "waf": False},
    "amazon cloudfront": {"provider": "Amazon CloudFront", "cdn": True, "waf": False},
    "aws waf": {"provider": "AWS WAF", "cdn": False, "waf": True},
    "azure cdn": {"provider": "Azure CDN", "cdn": True, "waf": False},
    "bunny": {"provider": "Bunny CDN", "cdn": True, "waf": False},
    "bunnycdn": {"provider": "Bunny CDN", "cdn": True, "waf": False},
    "cloudflare": {"provider": "Cloudflare", "cdn": True, "waf": True},
    "cloudflare bot management": {"provider": "Cloudflare", "cdn": True, "waf": True},
    "datadome": {"provider": "DataDome", "cdn": False, "waf": True},
    "fastly": {"provider": "Fastly", "cdn": True, "waf": False},
    "google cloud cdn": {"provider": "Google Cloud CDN", "cdn": True, "waf": False},
    "imperva": {"provider": "Imperva", "cdn": True, "waf": True},
    "incapsula": {"provider": "Imperva", "cdn": True, "waf": True},
    "keycdn": {"provider": "KeyCDN", "cdn": True, "waf": False},
    "stackpath": {"provider": "StackPath", "cdn": True, "waf": False},
    "sucuri": {"provider": "Sucuri", "cdn": True, "waf": True},
    "wordfence": {"provider": "Wordfence", "cdn": False, "waf": True},
}
EDGE_PROVIDER_ALIASES = {
    "akamai": "Akamai", "arvancloud": "ArvanCloud", "aws": "AWS WAF",
    "cloudflare": "Cloudflare", "cloudfront": "Amazon CloudFront", "fastly": "Fastly",
    "gcore": "Gcore", "google": "Google Cloud CDN", "imperva": "Imperva",
    "incapsula": "Imperva", "stackpath": "StackPath", "sucuri": "Sucuri",
}
WORDPRESS_VERSION_PATTERNS = (
    re.compile(r"\bwordpress(?:\s+(?:version|core))?\s*[=:]?\s*v?(\d+\.\d+(?:\.\d+)?)\b", re.I),
    re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']wordpress\s+(\d+\.\d+(?:\.\d+)?)[\"']", re.I),
    re.compile(r"wordpress\.org/?\?v=(\d+\.\d+(?:\.\d+)?)", re.I),
)
WORDPRESS_OPML_VERSION_PATTERN = re.compile(r"generator\s*=\s*[\"']wordpress/(\d+\.\d+(?:\.\d+)?)[\"']", re.I)
CORE_ASSET_VERSION_PATTERN = re.compile(
    r"(wp-includes/(?:js/wp-emoji-release\.min\.js|js/wp-embed\.min\.js|css/dashicons\.min\.css|css/dist/block-library/style\.min\.css))"
    r"[^\"'\s]*?[?&]ver=(\d+\.\d+(?:\.\d+)?)", re.I
)
README_VERSION_PATTERN = re.compile(r"\bversion\s+(\d+\.\d+(?:\.\d+)?)\b", re.I)
WPSCAN_CORE_VERSION_PATTERN = re.compile(
    r"(?:\[\+\]\s*)?wordpress\s+version\s+(\d+\.\d+(?:\.\d+)?)\b", re.I
)
COMPONENT_VERSION_PATTERN = r"\d+(?:\.\d+){1,3}"
COMPONENT_README_VERSION_PATTERN = re.compile(
    rf"^\s*(?:stable\s+tag|version)\s*:\s*({COMPONENT_VERSION_PATTERN})\s*$", re.I | re.M
)
COMPONENT_ASSET_PATTERN = re.compile(
    r"wp-content/(?P<kind>plugins|themes)/(?P<slug>[a-z0-9][a-z0-9._-]{0,127})/"
    r"(?P<asset>[^\"'\s<>]+)", re.I
)
COMPONENT_ASSET_VERSION_PATTERN = re.compile(
    rf"[?&](?:(?:amp|#0*38);)?ver=({COMPONENT_VERSION_PATTERN})(?=$|[&#\"'])", re.I
)

PROTOCOL_PROBE_SPECS = {
    "protocol_http1": {"protocol": "HTTP/1.x", "family": "HTTP/1", "curl_flag": "--http1.1"},
    "protocol_http2": {"protocol": "HTTP/2", "family": "HTTP/2", "curl_flag": "--http2"},
    "protocol_http3": {"protocol": "HTTP/3", "family": "HTTP/3", "curl_flag": "--http3-only"},
}
PROTOCOL_VERSION_MARKER = "RECONLINE_HTTP_VERSION="


def protocol_probe_command(url: str, curl_flag: str) -> list[str]:
    """Negotiate one HTTP family with a small HEAD request, never DoS traffic."""
    return [
        "curl", "--insecure", "--head", "--location", "--max-redirs", "5",
        "--max-time", "18", "--silent", "--show-error", curl_flag,
        "--output", "/dev/null", "--write-out", f"{PROTOCOL_VERSION_MARKER}%{{http_version}}\n", url,
    ]

TOOLS = {
    "headers": lambda url: ["curl", "--insecure", "-I", "--max-time", "25", "--location", "--silent",
                            "--show-error", url],
    "httpx": lambda url: [PROJECTDISCOVERY_HTTPX, "-u", url, "-title", "-status-code", "-tech-detect",
                          "-web-server", "-cdn", "-http2", "-json", "-no-color",
                          "-no-fallback-scheme", "-silent"],
    **{
        name: (lambda url, flag=spec["curl_flag"]: protocol_probe_command(url, flag))
        for name, spec in PROTOCOL_PROBE_SPECS.items()
    },
    "waf": lambda url: ["wafw00f", url, "-a"],
    "wordpress": lambda url: [WPPROBE, "scan", "--url", url, "--mode", WPPROBE_MODE,
                              "--threads", "8", "--rate-limit", "25"],
    "wordpress_readme": lambda url: ["curl", "--insecure", "--fail", "--max-time", "20", "--location", "--silent",
                                      "--show-error", "--max-filesize", "750000",
                                      f"{url.rstrip('/')}/readme.html"],
    "wordpress_feed": lambda url: ["curl", "--insecure", "--fail", "--max-time", "20", "--location", "--silent",
                                    "--show-error", "--max-filesize", "750000",
                                    f"{url.rstrip('/')}/feed/"],
    "wordpress_api": lambda url: ["curl", "--insecure", "--fail", "--max-time", "20", "--location", "--silent",
                                   "--show-error", "--max-filesize", "750000",
                                   f"{url.rstrip('/')}/wp-json/"],
    "wordpress_homepage": lambda url: ["curl", "--insecure", "--max-time", "20", "--location", "--silent",
                                        "--show-error", "--max-filesize", "750000", url],
    "wordpress_login": lambda url: ["curl", "--insecure", "--fail", "--max-time", "20", "--location", "--silent",
                                     "--show-error", "--max-filesize", "750000",
                                     f"{url.rstrip('/')}/wp-login.php"],
    "wordpress_opml": lambda url: ["curl", "--insecure", "--fail", "--max-time", "20", "--location", "--silent",
                                    "--show-error", "--max-filesize", "750000",
                                    f"{url.rstrip('/')}/wp-links-opml.php"],
    "xmlrpc": lambda url: ["curl", "--insecure", "--fail", "--max-time", "20", "--location", "--silent", "--show-error",
                             "--header", "Content-Type: text/xml", "--data-binary",
                             "<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>",
                             f"{url.rstrip('/')}/xmlrpc.php"],
    "technology": lambda url: ["whatweb", "--color=never", "--no-errors", url],
    "dns": lambda url: ["dig", "+short", urlsplit(url).hostname, "A"],
    "robots": lambda url: ["curl", "--insecure", "--fail", "--max-time", "15", "--location", "--silent",
                           "--show-error", f"{url.rstrip('/')}/robots.txt"],
}

for plugin_slug in VULNERABLE_PLUGINS:
    OPTIONAL_ENDPOINT_TOOLS.add(f"plugin_{plugin_slug}")
    TOOLS[f"plugin_{plugin_slug}"] = lambda url, slug=plugin_slug: [
        "curl", "--insecure", "--fail", "--max-time", "20", "--location", "--silent", "--show-error",
        "--max-filesize", "750000", f"{url.rstrip('/')}/wp-content/plugins/{slug}/readme.txt",
    ]

TIMEOUTS = {
    "headers": 35, "httpx": 45, "waf": 70, "wordpress": 240,
    "protocol_http1": 25, "protocol_http2": 25, "protocol_http3": 25,
    "wordpress_readme": 30, "wordpress_feed": 30, "wordpress_api": 30, "wordpress_homepage": 30,
    "wordpress_login": 30, "wordpress_opml": 30,
    "technology": 45, "dns": 20, "robots": 25, "xmlrpc": 30,
}
TIMEOUTS.update({f"plugin_{slug}": 30 for slug in VULNERABLE_PLUGINS})
TARGET_WORKERS = 6


def normalize_url(value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValueError("Enter a website URL.")
    if "://" not in value:
        value = f"https://{value}"

    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise ValueError("That URL does not contain a valid hostname.")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not accepted.")

    hostname = parsed.hostname.encode("idna").decode("ascii")
    netloc = hostname
    if ":" in hostname and not hostname.startswith("["):
        netloc = f"[{hostname}]"
    if parsed.port:
        netloc += f":{parsed.port}"
    return urlunsplit((parsed.scheme, netloc, parsed.path or "/", parsed.query, ""))


def run_tool(name: str, url: str) -> dict:
    command = TOOLS[name](url)
    output_path: Path | None = None
    display_command = list(command)
    if name == "wordpress":
        with tempfile.NamedTemporaryFile(prefix="reconline-wpprobe-", suffix=".json", delete=False) as output_file:
            output_path = Path(output_file.name)
        command = [*command, "--output", str(output_path)]
        display_command = [*display_command, "--output", "<temporary-wpprobe-output.json>"]
    started = time.monotonic()
    try:
        environment = {**os.environ, "NO_COLOR": "1"}
        if name == "wordpress":
            environment["WPPROBE_NO_UPDATE_CHECK"] = "1"
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=TIMEOUTS[name],
            check=False,
            env=environment,
        )
        stdout = result.stdout.strip()
        stderr = result.stderr.strip()
        diagnostics = "\n".join(part for part in (stdout, stderr) if part)
        output = diagnostics
        if output_path is not None:
            try:
                file_output = output_path.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeError):
                file_output = ""
            if file_output:
                output = file_output
        success_codes = TOOL_SUCCESS_EXIT_CODES.get(name, {0})
        ok = result.returncode in success_codes and (output_path is None or bool(file_output))
        expected_miss = (
            name in OPTIONAL_ENDPOINT_TOOLS and result.returncode == 22
        ) or (name in PROTOCOL_PROBE_SPECS and not ok)
        fallback_error = (
            "WPProbe completed without producing its JSON report."
            if name == "wordpress" and result.returncode in success_codes
            else f"Exited with status {result.returncode}."
        )
        return {
            "name": name,
            "command": " ".join(display_command),
            "ok": ok,
            "exit_code": result.returncode,
            "error_type": None if ok else "output" if name == "wordpress" and result.returncode in success_codes else "exit",
            "error": None if ok else concise_error(diagnostics, fallback_error),
            "expected_miss": expected_miss,
            "duration": round(time.monotonic() - started, 2),
            # WPProbe output must remain complete or its JSON (and the tail end
            # of a large plugin inventory) would be lost. Other command output
            # remains bounded for archive safety.
            "output": (output if name == "wordpress" else output[-40_000:]) or "Command completed without output.",
        }
    except FileNotFoundError:
        return {
            "name": name, "command": " ".join(display_command), "ok": False, "exit_code": None,
            "error_type": "missing_tool", "error": f"{command[0]} is not installed or is not available on PATH.",
            "duration": round(time.monotonic() - started, 2),
            "output": f"{command[0]} is not installed or is not available on PATH.",
        }
    except subprocess.TimeoutExpired as exc:
        partial = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        return {
            "name": name, "command": " ".join(display_command), "ok": False, "exit_code": None,
            "error_type": "timeout", "error": f"Timed out after {TIMEOUTS[name]} seconds.",
            "expected_miss": name in PROTOCOL_PROBE_SPECS,
            "duration": round(time.monotonic() - started, 2),
            "output": (partial + f"\nTimed out after {TIMEOUTS[name]} seconds.").strip(),
        }
    except Exception as exc:
        return {
            "name": name, "command": " ".join(display_command), "ok": False, "exit_code": None,
            "error_type": "internal", "error": f"{type(exc).__name__}: {exc}",
            "duration": round(time.monotonic() - started, 2),
            "output": f"Tool failed unexpectedly: {type(exc).__name__}: {exc}",
        }
    finally:
        if output_path is not None:
            try:
                output_path.unlink(missing_ok=True)
            except OSError:
                pass


def concise_error(output: str, fallback: str) -> str:
    """Return a short, archive-safe explanation instead of all raw output."""
    lines = [line.strip() for line in (output or "").splitlines() if line.strip()]
    informative = next((line for line in reversed(lines) if not line.startswith("{")), fallback)
    return informative[:280]


def find_wordpress_versions(output: str, *, readme: bool = False) -> list[str]:
    """Return versions only when attached to a WordPress-specific signature."""
    patterns = (*WORDPRESS_VERSION_PATTERNS, README_VERSION_PATTERN) if readme else WORDPRESS_VERSION_PATTERNS
    versions = {match.group(1) for pattern in patterns for match in pattern.finditer(output or "")}
    return sorted(versions, key=lambda item: tuple(map(int, item.split("."))))


def parse_wpscan_json(output: str) -> dict:
    """Parse legacy WPScan JSON kept in older archived reports."""
    try:
        text = (output or "").lstrip()
        data, _ = json.JSONDecoder().raw_decode(text or "{}")
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}


def parse_wpprobe_json(output: str) -> dict:
    """Return the first target from WPProbe's always-array JSON report."""
    try:
        data = json.loads((output or "").strip() or "[]")
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    if not isinstance(data, list):
        return {}
    target = next((item for item in data if isinstance(item, dict)), None)
    return target or {}


def parse_wordpress_scanner_json(output: str) -> dict:
    """Read current WPProbe output while remaining compatible with WPScan archives."""
    return parse_wpprobe_json(output) or parse_wpscan_json(output)


def parse_httpx_json(output: str) -> dict:
    """Return the first valid httpx JSONL result, ignoring banners or warnings."""
    for line in (output or "").splitlines():
        candidate = line.strip()
        if not candidate.startswith("{"):
            continue
        try:
            data = json.loads(candidate)
        except (json.JSONDecodeError, TypeError, ValueError):
            continue
        if isinstance(data, dict):
            return data
    return {}


SERVER_PRODUCT_PATTERN = re.compile(
    r"^(?P<name>[^/]+?)/v?(?P<version>\d+(?:\.\d+)+(?:[-+._a-z0-9]*)?)\b", re.I
)
KNOWN_WEB_SERVERS = (
    "apache", "apache http server", "caddy", "envoy", "gunicorn", "haproxy", "lighttpd", "litespeed",
    "microsoft-iis", "nginx", "openresty", "tomcat", "traefik", "varnish", "werkzeug",
)
SERVER_DOS_CATALOG_VERSION = "2026-08-09"
SERVER_DOS_ADVISORIES = (
    {
        "key": "http2-bomb-apache", "products": ("apache",), "name": "HTTP/2 Bomb",
        "cve": "CVE-2026-49975", "attack_type": "HPACK amplification + slow HTTP/2 flow-control stall",
        "affected_ranges": (("2.4.17", "2.4.67"),), "fixed_in": "Apache HTTP Server 2.4.68 / mod_h2 2.0.41",
        "requires_protocol": "HTTP/2", "severity": "moderate", "amplification": "~4,000:1",
        "demo_impact": "32 GB in ~18s (disclosure test)", "show_fixed": True,
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2026-49975",
    },
    {
        "key": "http2-bomb-nginx", "products": ("nginx",), "name": "HTTP/2 Bomb",
        "cve": None, "attack_type": "HPACK amplification + slow HTTP/2 flow-control stall",
        "affected_ranges": (("0.0.0", "1.29.7"),), "fixed_in": "nginx 1.29.8",
        "requires_protocol": "HTTP/2", "severity": "high", "amplification": "~70:1",
        "demo_impact": "32 GB in ~45s (disclosure test)", "show_fixed": True,
        "source": "Red Hat HTTP/2 Bomb bulletin; no nginx-specific CVE assigned",
        "source_url": "https://access.redhat.com/security/vulnerabilities/RHSB-2026-007",
    },
    {
        "key": "http2-bomb-envoy", "products": ("envoy",),
        "name": "HTTP/2 HPACK amplification (HTTP/2 Bomb class)", "cve": "CVE-2026-47774",
        "attack_type": "Cookie size-accounting bypass + HPACK decoded-size amplification",
        "affected_ranges": (("0.0.0", "1.35.10"), ("1.36.0", "1.36.6"),
                            ("1.37.0", "1.37.2"), ("1.38.0", "1.38.0")),
        "fixed_in": "Envoy 1.35.11, 1.36.7, 1.37.3, 1.38.1, or 1.39+",
        "requires_protocol": "HTTP/2", "severity": "high", "amplification": "~5,700:1",
        "demo_impact": "32 GB in ~10s (disclosure test)", "show_fixed": True,
        "source": "Envoy security advisory GHSA-22m2-hvr2-xqc8",
        "source_url": "https://github.com/envoyproxy/envoy/security/advisories/GHSA-22m2-hvr2-xqc8",
    },
    {
        "key": "http2-bomb-pingora", "products": ("pingora",), "name": "HTTP/2 Bomb",
        "cve": None, "attack_type": "HPACK amplification + slow HTTP/2 flow-control stall",
        "configuration_only": True, "fixed_in": "No public vendor fix confirmed at catalog date",
        "requires_protocol": "HTTP/2", "severity": "high", "amplification": "~68:1",
        "demo_impact": "Not published", "show_fixed": True,
        "configuration_note": "The research includes Pingora, but no versioned vendor advisory supports exact range matching.",
        "source": "CSA HTTP/2 Bomb disclosure",
        "source_url": "https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_research_note_http2_bomb_ai_discovered_dos_20260604-csa-styled.pdf",
    },
    {
        "key": "http2-bomb-iis", "products": ("iis",), "name": "HTTP/2 Bomb",
        "cve": None, "attack_type": "HPACK amplification + slow HTTP/2 flow-control stall",
        "configuration_only": True, "fixed_in": "No public fix confirmed at catalog date; IIS/OS build is required",
        "requires_protocol": "HTTP/2", "severity": "high", "amplification": "~68:1",
        "demo_impact": "64 GB in ~45s on Windows Server 2025 (disclosure test)", "show_fixed": True,
        "configuration_note": "The research includes IIS, but the generic IIS banner cannot identify the Windows build or patch state.",
        "source": "CSA HTTP/2 Bomb disclosure",
        "source_url": "https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/06/CSA_research_note_http2_bomb_ai_discovered_dos_20260604-csa-styled.pdf",
    },
    {
        "key": "apache-continuation-flood", "products": ("apache",), "name": "HTTP/2 CONTINUATION Flood",
        "cve": "CVE-2024-27316", "attack_type": "Endless CONTINUATION frames causing memory exhaustion",
        "affected_ranges": (("2.4.17", "2.4.58"),), "fixed_in": "Apache HTTP Server 2.4.59",
        "requires_protocol": "HTTP/2", "severity": "moderate",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2024-27316",
    },
    {
        "key": "apache-h2-slowloris", "products": ("apache",), "name": "HTTP/2 Slowloris-style window stall",
        "cve": "CVE-2023-43622", "attack_type": "Initial window size zero holds connections and exhausts workers",
        "affected_ranges": (("2.4.55", "2.4.57"),), "fixed_in": "Apache HTTP Server 2.4.58",
        "requires_protocol": "HTTP/2", "severity": "low",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2023-43622",
    },
    {
        "key": "apache-h2-rapid-reset-memory", "products": ("apache",),
        "name": "HTTP/2 reset memory exhaustion", "cve": "CVE-2023-45802",
        "attack_type": "RST_STREAM memory retention related to Rapid Reset traffic",
        "affected_ranges": (("2.4.17", "2.4.57"),), "fixed_in": "Apache HTTP Server 2.4.58",
        "requires_protocol": "HTTP/2", "severity": "moderate",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2023-45802",
    },
    {
        "key": "apache-proxy-h2-assertion", "products": ("apache",),
        "name": "mod_proxy_http2 assertion DoS", "cve": "CVE-2025-49630",
        "attack_type": "HTTP/2 reverse-proxy assertion crash", "configuration_only": True,
        "affected_ranges": (("2.4.26", "2.4.63"),), "fixed_in": "Apache HTTP Server 2.4.64",
        "requires_protocol": "HTTP/2", "severity": "low",
        "configuration_note": "Requires an HTTP/2 backend and ProxyPreserveHost On.",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2025-49630",
    },
    {
        "key": "nginx-data-dribble", "products": ("nginx",), "name": "HTTP/2 Data Dribble",
        "cve": "CVE-2019-9511", "attack_type": "Small window updates causing excessive CPU usage",
        "affected_ranges": (("1.9.5", "1.16.0"), ("1.17.0", "1.17.2")),
        "fixed_in": "nginx 1.16.1 or 1.17.3", "requires_protocol": "HTTP/2", "severity": "medium",
        "source": "nginx security advisory", "source_url": "https://nginx.org/en/security_advisories.html",
    },
    {
        "key": "nginx-resource-loop", "products": ("nginx",), "name": "HTTP/2 Resource Loop",
        "cve": "CVE-2019-9513", "attack_type": "Priority changes causing excessive CPU usage",
        "affected_ranges": (("1.9.5", "1.16.0"), ("1.17.0", "1.17.2")),
        "fixed_in": "nginx 1.16.1 or 1.17.3", "requires_protocol": "HTTP/2", "severity": "low",
        "source": "nginx security advisory", "source_url": "https://nginx.org/en/security_advisories.html",
    },
    {
        "key": "nginx-zero-length-headers", "products": ("nginx",),
        "name": "HTTP/2 Zero-Length Headers Leak", "cve": "CVE-2019-9516",
        "attack_type": "Zero-length headers causing excessive memory usage",
        "affected_ranges": (("1.9.5", "1.16.0"), ("1.17.0", "1.17.2")),
        "fixed_in": "nginx 1.16.1 or 1.17.3", "requires_protocol": "HTTP/2", "severity": "low",
        "source": "nginx security advisory", "source_url": "https://nginx.org/en/security_advisories.html",
    },
    {
        "key": "nginx-h2-memory", "products": ("nginx",), "name": "HTTP/2 excessive memory DoS",
        "cve": "CVE-2018-16843", "attack_type": "HTTP/2 requests causing excessive memory usage",
        "affected_ranges": (("1.9.5", "1.14.0"), ("1.15.0", "1.15.5")),
        "fixed_in": "nginx 1.14.1 or 1.15.6", "requires_protocol": "HTTP/2", "severity": "low",
        "source": "nginx security advisory", "source_url": "https://nginx.org/en/security_advisories.html",
    },
    {
        "key": "nginx-h2-cpu", "products": ("nginx",), "name": "HTTP/2 excessive CPU DoS",
        "cve": "CVE-2018-16844", "attack_type": "HTTP/2 requests causing excessive CPU usage",
        "affected_ranges": (("1.9.5", "1.14.0"), ("1.15.0", "1.15.5")),
        "fixed_in": "nginx 1.14.1 or 1.15.6", "requires_protocol": "HTTP/2", "severity": "low",
        "source": "nginx security advisory", "source_url": "https://nginx.org/en/security_advisories.html",
    },
    {
        "key": "rapid-reset-review", "products": ("apache", "nginx", "envoy", "iis", "pingora", "caddy", "litespeed"),
        "name": "HTTP/2 Rapid Reset", "cve": "CVE-2023-44487",
        "attack_type": "Rapid RST_STREAM request cancellation causing asymmetric server work",
        "configuration_only": True, "requires_protocol": "HTTP/2", "severity": "high",
        "fixed_in": "Vendor/library and traffic-control dependent; verify deployed mitigation",
        "configuration_note": "HTTP/2 support is observed, but banner/version alone cannot verify mitigation.",
        "source": "CISA HTTP/2 Rapid Reset advisory",
        "source_url": "https://www.cisa.gov/news-events/alerts/2023/10/10/http2-rapid-reset-vulnerability-cve-2023-44487",
    },
    {
        "key": "slowloris-review", "products": ("apache", "nginx", "envoy", "iis", "pingora", "caddy", "litespeed", "openresty"),
        "name": "Slowloris / Slow HTTP Headers", "cve": None,
        "attack_type": "Slow partial HTTP requests retain connection or worker resources",
        "configuration_only": True, "requires_protocol": "HTTP/1", "severity": "review",
        "fixed_in": "Configuration-dependent: verify header/body timeouts, connection limits, and edge protection",
        "configuration_note": "A server banner cannot establish Slowloris vulnerability; configuration review is required.",
        "source": "Apache HTTP Server security tips",
        "source_url": "https://httpd.apache.org/docs/2.4/misc/security_tips.html#dos",
    },
)

REQUEST_DESYNC_CATALOG_VERSION = "2026-08-09"
SERVER_DESYNC_ADVISORIES = (
    {
        "key": "apache-mod-proxy-rewrite", "products": ("apache",),
        "name": "mod_rewrite + mod_proxy request splitting/smuggling", "cve": "CVE-2023-25690",
        "affected_ranges": (("2.4.0", "2.4.55"),), "fixed_in": "Apache HTTP Server 2.4.56",
        "requires_protocol": "HTTP/1", "setup": "mod_proxy plus a RewriteRule or ProxyPassMatch that reinserts user-controlled request-target data",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2023-25690",
    },
    {
        "key": "apache-ajp-smuggling-2022-36760", "products": ("apache",),
        "name": "mod_proxy_ajp request smuggling", "cve": "CVE-2022-36760",
        "affected_ranges": (("2.4.0", "2.4.54"),), "fixed_in": "Apache HTTP Server 2.4.55",
        "requires_protocol": "HTTP/1", "setup": "mod_proxy_ajp forwarding to an AJP back end",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2022-36760",
    },
    {
        "key": "apache-ajp-smuggling-2022-26377", "products": ("apache",),
        "name": "mod_proxy_ajp request smuggling", "cve": "CVE-2022-26377",
        "affected_ranges": (("2.4.0", "2.4.53"),), "fixed_in": "Apache HTTP Server 2.4.54",
        "requires_protocol": "HTTP/1", "setup": "mod_proxy_ajp forwarding to an AJP back end",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2022-26377",
    },
    {
        "key": "apache-h2-method-splitting", "products": ("apache",),
        "name": "HTTP/2 method injection through mod_proxy", "cve": "CVE-2021-33193",
        "affected_ranges": (("2.4.17", "2.4.48"),), "fixed_in": "Apache HTTP Server 2.4.49",
        "requires_protocol": "HTTP/2", "setup": "HTTP/2 front end with mod_proxy forwarding",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2021-33193",
    },
    {
        "key": "apache-parser-whitespace", "products": ("apache",),
        "name": "HTTP/1 parser whitespace desynchronization", "cve": "CVE-2016-8743",
        "affected_ranges": (("2.4.0", "2.4.23"),), "fixed_in": "Apache HTTP Server 2.4.25 with strict parsing defaults",
        "requires_protocol": "HTTP/1", "setup": "Apache in a proxy/application-server chain; unsafe parsing configuration can reintroduce risk",
        "source": "Apache HTTP Server security advisory",
        "source_url": "https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2016-8743",
    },
    {
        "key": "haproxy-duplicate-content-length", "products": ("haproxy",),
        "name": "Duplicate Content-Length request smuggling", "cve": "CVE-2021-40346",
        "affected_ranges": (("2.0.0", "2.0.24"), ("2.2.0", "2.2.16"),
                            ("2.3.0", "2.3.13"), ("2.4.0", "2.4.3")),
        "fixed_in": "HAProxy 2.0.25, 2.2.17, 2.3.14, or 2.4.4",
        "requires_protocol": "HTTP/1", "setup": "HAProxy parsing duplicate Content-Length headers in an HTTP proxy chain",
        "source": "HAProxy security advisory",
        "source_url": "https://www.haproxy.com/blog/september-2021-duplicate-content-length-header-fixed",
    },
    {
        "key": "haproxy-empty-content-length", "products": ("haproxy",),
        "name": "Empty Content-Length forwarding ambiguity", "cve": "CVE-2023-40225",
        "affected_ranges": (("2.0.0", "2.0.32"), ("2.2.0", "2.2.30"),
                            ("2.4.0", "2.4.23"), ("2.6.0", "2.6.14"),
                            ("2.7.0", "2.7.9"), ("2.8.0", "2.8.1")),
        "fixed_in": "HAProxy 2.0.33, 2.2.31, 2.4.24, 2.6.15, 2.7.10, or 2.8.2",
        "requires_protocol": "HTTP/1", "setup": "HTX mode plus a non-compliant back end that interprets an empty Content-Length as zero",
        "source": "HAProxy security advisory",
        "source_url": "https://www.haproxy.com/blog/august-2023-cve-2023-40225-empty-content-length-header-vulnerability-fixed",
    },
)

DESYNC_VARIANTS = (
    {"key": "cl0", "name": "CL.0", "requires_protocol": "HTTP/1",
     "requirements": ("front end honors Content-Length", "back end treats the body length as zero", "connection reuse or tunnelling path")},
    {"key": "zero-cl", "name": "0.CL", "requires_protocol": "HTTP/1",
     "requirements": ("front end treats the body length as zero", "back end honors Content-Length", "early-response gadget or double desync")},
    {"key": "cl-te", "name": "CL.TE / TE.CL / TE.TE", "requires_protocol": "HTTP/1",
     "requirements": ("multi-hop HTTP chain", "front/back-end framing parser disagreement", "reused connection or tunnelling path")},
    {"key": "h2-zero", "name": "H2.0", "requires_protocol": "HTTP/2",
     "requirements": ("HTTP/2 accepted at the front end", "downgrade to HTTP/1 upstream", "back end treats the request body length as zero")},
    {"key": "h2-cl", "name": "H2.CL / H2.TE", "requires_protocol": "HTTP/2",
     "requirements": ("HTTP/2 accepted at the front end", "HTTP/2-to-HTTP/1 downgrade", "unsafe Content-Length or Transfer-Encoding reconstruction")},
    {"key": "client-side", "name": "Client-side desync", "requires_protocol": "HTTP/1",
     "requirements": ("browser-compatible request reaches the endpoint", "server responds without consuming the body", "client connection remains reusable")},
    {"key": "pause-based", "name": "Pause-based CL.0", "requires_protocol": "HTTP/1",
     "requirements": ("early server response before the request is complete", "connection remains reusable", "follow-up request can be influenced")},
)

PROXY_EVIDENCE_HEADERS = (
    "via", "x-cache", "x-cache-hits", "x-served-by", "x-varnish", "x-proxy-cache",
    "cf-ray", "x-amz-cf-id", "x-sucuri-id", "x-azure-ref", "x-envoy-upstream-service-time",
)


def split_server_banner(banner: str) -> tuple[str | None, str | None]:
    """Split a response server banner without guessing unrelated versions."""
    cleaned = re.sub(r"\s+", " ", str(banner or "")).strip()
    if not cleaned:
        return None, None
    match = SERVER_PRODUCT_PATTERN.match(cleaned)
    if match:
        return match.group("name").strip(), match.group("version")
    # A few servers expose `Product 1.2.3` rather than `Product/1.2.3`.
    match = re.match(
        r"^(?P<name>[a-z][a-z0-9._-]*(?:\s+[a-z][a-z0-9._-]*)?)\s+"
        r"v?(?P<version>\d+(?:\.\d+)+(?:[-+._a-z0-9]*)?)\b", cleaned, re.I
    )
    if match:
        return match.group("name").strip(), match.group("version")
    return cleaned.split(" ", 1)[0], None


def detect_server_identity(header_output: str, httpx_output: str, technology_output: str = "") -> dict:
    """Record the externally visible server product/version with source evidence."""
    candidates: list[tuple[str, str]] = []
    for line in (header_output or "").splitlines():
        if line.lower().startswith("server:"):
            value = line.split(":", 1)[1].strip()
            if value:
                candidates.append(("response header", value))

    httpx_data = parse_httpx_json(httpx_output)
    webserver = httpx_data.get("webserver") or httpx_data.get("web_server")
    if isinstance(webserver, str) and webserver.strip():
        candidates.append(("httpx", webserver.strip()))

    technologies = httpx_data.get("tech", [])
    if isinstance(technologies, str):
        technologies = [technologies]
    for technology in technologies:
        if not isinstance(technology, str):
            continue
        match = re.match(r"^(.+?):(\d+(?:\.\d+)+[^:]*)$", technology.strip())
        if match and match.group(1).strip().lower() in KNOWN_WEB_SERVERS:
            candidates.append(("httpx technology", f"{match.group(1).strip()}/{match.group(2).strip()}"))

    # WhatWeb often formats this as HTTPServer[platform][Apache/2.4.58].
    for product in KNOWN_WEB_SERVERS:
        match = re.search(
            rf"\b({re.escape(product)})[/ ](\d+(?:\.\d+)+(?:[-+._a-z0-9]*))\b",
            technology_output or "", re.I,
        )
        if match:
            candidates.append(("WhatWeb", f"{match.group(1)}/{match.group(2)}"))

    evidence = []
    seen = set()
    for source, banner in candidates:
        name, version = split_server_banner(banner)
        key = (source, banner.lower())
        if key in seen:
            continue
        seen.add(key)
        evidence.append({"source": source, "banner": banner, "name": name, "version": version})

    # The last Server header represents the final response after redirects.
    header_evidence = [item for item in evidence if item["source"] == "response header"]
    selected = header_evidence[-1] if header_evidence else (evidence[0] if evidence else {})
    # If the selected product has no version, accept corroborating version data
    # only for the same product. This avoids reporting an origin behind a CDN as
    # though it were the externally contacted server.
    if selected and not selected.get("version"):
        corroborating = next((
            item for item in evidence
            if item.get("version") and item.get("name", "").lower() == selected.get("name", "").lower()
        ), None)
        if corroborating:
            selected = {**selected, "version": corroborating["version"]}
    return {
        "server_banner": selected.get("banner"),
        "server_name": selected.get("name"),
        "server_version": selected.get("version"),
        "server_evidence": evidence,
    }


def normalize_curl_http_version(value: str | None) -> str | None:
    version = str(value or "").strip()
    if version in {"1", "1.0", "1.1"}:
        return f"HTTP/{version}"
    if version in {"2", "2.0"}:
        return "HTTP/2"
    if version in {"3", "3.0"}:
        return "HTTP/3"
    return None


def parse_protocol_probe(name: str, result: dict | None) -> dict:
    spec = PROTOCOL_PROBE_SPECS[name]
    output = str((result or {}).get("output") or "")
    match = re.search(rf"{re.escape(PROTOCOL_VERSION_MARKER)}([^\s]+)", output)
    negotiated = normalize_curl_http_version(match.group(1) if match else None)
    family = spec["family"]
    supported = bool(negotiated and (
        negotiated.startswith("HTTP/1") if family == "HTTP/1" else negotiated == family
    ))
    if supported:
        status = "supported"
        detail = f"A forced {spec['protocol']} request negotiated {negotiated}."
    elif (result or {}).get("ok") and negotiated:
        status = "not_supported"
        detail = f"The {spec['protocol']} offer completed but negotiated {negotiated} instead."
        supported = False
    else:
        status = "not_confirmed"
        detail = (result or {}).get("error") or f"The {spec['protocol']} probe did not confirm compatibility."
        supported = None
    return {
        "protocol": spec["protocol"], "family": family, "status": status,
        "supported": supported, "negotiated": negotiated,
        "source": f"curl {spec['curl_flag']} negotiation", "detail": detail,
        "checked": result is not None, "passive_only": True,
    }


def detect_communication_protocol(
    header_output: str, httpx_output: str, protocol_results: dict | None = None,
) -> dict:
    """Extract observed protocols plus explicit, low-impact compatibility probes."""
    observations = []
    for line in (header_output or "").splitlines():
        match = re.match(r"^HTTP/(?P<version>0\.9|1\.0|1\.1|2(?:\.0)?|3(?:\.0)?)\s+\d{3}\b", line.strip(), re.I)
        if not match:
            continue
        version = match.group("version")
        protocol = f"HTTP/{version}"
        protocol = protocol.replace("HTTP/2.0", "HTTP/2").replace("HTTP/3.0", "HTTP/3")
        observations.append({"protocol": protocol, "source": "response status line"})

    httpx_data = parse_httpx_json(httpx_output)
    if httpx_data.get("http2") is True:
        observations.append({"protocol": "HTTP/2", "source": "httpx HTTP/2 probe"})

    compatibility = []
    for name in PROTOCOL_PROBE_SPECS:
        if protocol_results is None or name not in protocol_results:
            continue
        item = parse_protocol_probe(name, protocol_results.get(name))
        compatibility.append(item)
        if item["supported"] and item["negotiated"]:
            observations.append({
                "protocol": item["negotiated"], "source": item["source"],
            })

    protocols = []
    for item in observations:
        if item["protocol"] not in protocols:
            protocols.append(item["protocol"])
    negotiated = next(
        (item["protocol"] for item in reversed(observations) if item["source"] == "response status line"),
        protocols[0] if protocols else None,
    )
    return {
        "communication_protocol": negotiated,
        "communication_protocols": protocols,
        "communication_protocol_evidence": observations,
        "protocol_compatibility": compatibility,
        "protocol_compatibility_checked": bool(compatibility),
        "protocol_compatibility_method": (
            "Forced curl negotiation for HTTP/1.1 and HTTP/2; direct HTTP/3-only negotiation."
            if compatibility else "No dedicated compatibility probes were stored."
        ),
    }


def backfill_saved_server_identity(analysis: dict) -> None:
    """Reuse archived Wappalyzer evidence; never contact an already-scanned site."""
    if analysis.get("server_banner") or analysis.get("server_name"):
        return
    selected = None
    for technology in analysis.get("wappalyzer_technologies") or []:
        if not isinstance(technology, str):
            continue
        match = re.match(r"^(.+?)(?::(\d+(?:\.\d+)+[^:]*))?$", technology.strip())
        if not match or match.group(1).strip().lower() not in KNOWN_WEB_SERVERS:
            continue
        name = match.group(1).strip()
        version = match.group(2).strip() if match.group(2) else None
        banner = f"{name}/{version}" if version else name
        candidate = {"banner": banner, "name": name, "version": version}
        selected = candidate if selected is None or version else selected
        if version:
            break
    if selected:
        analysis.update({
            "server_banner": selected["banner"],
            "server_name": selected["name"],
            "server_version": selected["version"],
            "server_evidence": [{
                "source": "archived Wappalyzer technology", **selected,
            }],
        })


def canonical_server_product(name: str | None) -> str | None:
    value = str(name or "").strip().lower()
    if value in {"apache", "apache http server", "httpd"}:
        return "apache"
    if value in {"nginx", "envoy", "caddy", "haproxy", "litespeed", "openresty", "pingora", "traefik", "varnish"}:
        return value
    if "microsoft-iis" in value or value == "iis":
        return "iis"
    return None


def protocol_is_observed(protocols: set[str], required: str) -> bool:
    if required == "HTTP/1":
        return any(item.startswith("HTTP/1") for item in protocols)
    return required in protocols


def required_protocol_compatibility(analysis: dict, required: str | None) -> bool | None:
    """Return True/False only from affirmative evidence or an explicit negative probe."""
    if not required:
        return True
    compatibility = [
        item for item in (analysis.get("protocol_compatibility") or [])
        if item.get("family") == required or item.get("protocol") == required
        or (required == "HTTP/1" and str(item.get("protocol", "")).startswith("HTTP/1"))
    ]
    if any(item.get("supported") is True for item in compatibility):
        return True
    protocols = set(analysis.get("communication_protocols") or [])
    if analysis.get("communication_protocol"):
        protocols.add(analysis["communication_protocol"])
    if protocol_is_observed(protocols, required):
        return True
    if any(item.get("supported") is False for item in compatibility):
        return False
    return None


def version_in_advisory_ranges(version: str | None, ranges) -> bool | None:
    if not version or not re.fullmatch(r"\d+(?:\.\d+){1,3}", str(version)):
        return None
    candidate = version_key(version)
    return any(version_key(lower) <= candidate <= version_key(upper) for lower, upper in ranges)


def assess_server_dos(analysis: dict) -> list[dict]:
    """Correlate passive server/protocol evidence; never send DoS test traffic."""
    product = canonical_server_product(analysis.get("server_name"))
    if not product:
        return []
    version = analysis.get("server_version")
    assessments = []
    for advisory in SERVER_DOS_ADVISORIES:
        if product not in advisory["products"]:
            continue
        required = advisory.get("requires_protocol")
        protocol_observed = required_protocol_compatibility(analysis, required)
        ranges = advisory.get("affected_ranges")
        version_affected = version_in_advisory_ranges(version, ranges) if ranges else None
        configuration_only = advisory.get("configuration_only", False)

        if ranges and version_affected is False:
            status = "not_affected"
            reason = f"Disclosed {product} version {version} is outside the affected range."
        elif required and protocol_observed is False:
            status = "not_exposed"
            reason = f"The dedicated compatibility probe did not negotiate {required} on the scanned endpoint."
        elif configuration_only:
            status = "review"
            reason = (
                f"Needs verification that {required} is exposed and deployment configuration evidence."
                if required and protocol_observed is None
                else advisory.get("configuration_note") or "Configuration evidence is required."
            )
        elif version_affected is True and protocol_observed is True:
            status = "affected"
            reason = "The disclosed server version and confirmed protocol compatibility match the advisory range."
        else:
            status = "review"
            missing = []
            if ranges and version_affected is None:
                missing.append("an exact server version")
            if required and protocol_observed is None:
                missing.append(f"{required} exposure")
            reason = f"Needs verification of {' and '.join(missing)}." if missing else "Additional deployment evidence is required."

        # Keep the main HTTP/2 Bomb row visible when fixed/not exposed. Older
        # product advisories are only useful when affected or needing review.
        if status in {"not_affected", "not_exposed"} and not advisory.get("show_fixed"):
            continue
        if status == "review" and ranges and version_affected is None and not advisory.get("show_fixed"):
            continue
        if configuration_only and required and protocol_observed is False and not advisory.get("show_fixed"):
            continue

        assessments.append({
            "key": advisory["key"], "name": advisory["name"], "cve": advisory.get("cve"),
            "attack_type": advisory["attack_type"], "severity": advisory["severity"],
            "status": status, "reason": reason, "server_product": product,
            "server_version": version, "affected_ranges": [f"{lower}–{upper}" for lower, upper in ranges or ()],
            "requires_protocol": required, "protocol_observed": protocol_observed,
            "fixed_in": advisory.get("fixed_in"), "amplification": advisory.get("amplification"),
            "demo_impact": advisory.get("demo_impact"), "source": advisory["source"],
            "source_url": advisory["source_url"], "catalog_version": SERVER_DOS_CATALOG_VERSION,
            "passive_only": True,
        })
    order = {"affected": 0, "review": 1, "not_exposed": 2, "not_affected": 3}
    return sorted(assessments, key=lambda item: (order[item["status"]], item["name"], item.get("cve") or ""))


def apply_server_dos_assessment(analysis: dict) -> None:
    assessments = assess_server_dos(analysis)
    analysis["server_dos_assessments"] = assessments
    analysis["server_dos_affected_count"] = sum(item["status"] == "affected" for item in assessments)
    analysis["server_dos_review_count"] = sum(item["status"] == "review" for item in assessments)
    analysis["server_dos_catalog_version"] = SERVER_DOS_CATALOG_VERSION
    analysis["server_dos_method"] = "Passive server-version and confirmed protocol-compatibility correlation; no DoS traffic sent."


def request_chain_surface(analysis: dict) -> dict:
    proxy_headers = analysis.get("proxy_header_evidence") or []
    edge_detected = bool(analysis.get("cdn_detected") or analysis.get("waf_detected"))
    product = canonical_server_product(analysis.get("server_name"))
    proxy_product = product in {"haproxy", "envoy", "traefik", "varnish", "pingora"}
    chain_detected = bool(proxy_headers or edge_detected or proxy_product)
    http1 = required_protocol_compatibility(analysis, "HTTP/1")
    http2 = required_protocol_compatibility(analysis, "HTTP/2")
    connection_header = str(analysis.get("response_connection_header") or "").lower()
    client_reuse = (
        "not indicated; response requested connection close" if "close" in connection_header
        else "possible under HTTP/1.1 defaults" if http1 is True
        else "not confirmed"
    )
    return {
        "front_end_chain": "observed" if chain_detected else "not observed externally",
        "front_end_chain_detected": chain_detected,
        "front_end_evidence": [
            *(["CDN/WAF edge detected"] if edge_detected else []),
            *([f"Externally visible proxy product: {analysis.get('server_name')}"] if proxy_product else []),
            *[f"{item['name']}: {item['value']}" for item in proxy_headers],
        ],
        "http1_compatible": http1,
        "http2_compatible": http2,
        "client_connection_reuse": client_reuse,
        "backend_connection_reuse": "not externally observable without a desync sequence",
        "backend_protocol": "not externally observable",
        "http2_to_http1_downgrade": "not externally observable",
        "request_body_consumption": "not tested; confirmation requires a potentially disruptive desync sequence",
        "early_response_gadget": "not tested",
        "parser_agreement": "not externally observable from ordinary requests",
        "active_validation": "not performed; no smuggled prefix or connection-poisoning payload sent",
    }


def desync_requirement_evidence(requirement: str, protocol_state: bool | None, surface: dict) -> dict:
    lower = requirement.lower()
    if "http/2 accepted" in lower:
        status = "confirmed" if protocol_state is True else "not compatible" if protocol_state is False else "unknown"
        evidence = "Dedicated HTTP/2 negotiation result."
    elif "multi-hop" in lower:
        status = "observed" if surface["front_end_chain_detected"] else "unknown"
        evidence = "; ".join(surface["front_end_evidence"]) or "No proxy header or edge fingerprint was exposed."
    elif "browser-compatible" in lower:
        status = "unknown"
        evidence = "Browser delivery, CORS, redirect, and credential behavior were not tested."
    elif "client connection remains reusable" in lower:
        status = "possible" if "possible" in surface["client_connection_reuse"] else "unknown"
        evidence = surface["client_connection_reuse"]
    elif "connection" in lower or "tunnelling" in lower:
        status = "unknown"
        evidence = surface["backend_connection_reuse"]
    elif "downgrade" in lower or "http/2-to-http/1" in lower:
        status = "unknown"
        evidence = surface["http2_to_http1_downgrade"]
    elif "early" in lower or "responds without consuming" in lower:
        status = "not tested"
        evidence = "A safe ordinary request cannot confirm early-response/body-consumption behavior."
    elif "parser" in lower or "honors content-length" in lower or "length as zero" in lower \
            or "unsafe content-length" in lower or "body length" in lower:
        status = "not tested"
        evidence = surface["request_body_consumption"]
    else:
        status = "unknown"
        evidence = "Requires deployment or controlled staging evidence."
    return {"requirement": requirement, "status": status, "evidence": evidence}


def assess_request_desync(analysis: dict) -> dict:
    """Assess CL.0/desync prerequisites without sending a smuggling payload."""
    product = canonical_server_product(analysis.get("server_name"))
    version = analysis.get("server_version")
    surface = request_chain_surface(analysis)
    variants = []
    for variant in DESYNC_VARIANTS:
        protocol_state = required_protocol_compatibility(analysis, variant["requires_protocol"])
        requirements = [
            desync_requirement_evidence(requirement, protocol_state, surface)
            for requirement in variant["requirements"]
        ]
        if protocol_state is False:
            status = "not_exposed"
            reason = f"The required {variant['requires_protocol']} compatibility probe was negative."
        else:
            status = "review"
            reason = (
                f"{variant['requires_protocol']} compatibility is confirmed, but parser and back-end behavior require controlled validation."
                if protocol_state is True else
                f"{variant['requires_protocol']} compatibility and deployment behavior are not fully confirmed."
            )
        variants.append({
            **variant, "status": status, "reason": reason,
            "protocol_compatible": protocol_state, "requirement_evidence": requirements,
            "unverified_requirements": [
                item["requirement"] for item in requirements if item["status"] not in {"confirmed", "observed"}
            ],
            "active_validation": False,
        })

    version_advisories = []
    if product:
        for advisory in SERVER_DESYNC_ADVISORIES:
            if product not in advisory["products"]:
                continue
            affected = version_in_advisory_ranges(version, advisory["affected_ranges"])
            if affected is not True:
                continue
            protocol_state = required_protocol_compatibility(analysis, advisory.get("requires_protocol"))
            status = "not_exposed" if protocol_state is False else "version_match"
            reason = (
                f"The required {advisory['requires_protocol']} protocol is not compatible on this endpoint."
                if protocol_state is False else
                "The disclosed version matches the advisory, but the required server module/setup is not externally confirmed."
            )
            version_advisories.append({
                **advisory, "status": status, "reason": reason,
                "server_product": product, "server_version": version,
                "affected_ranges": [f"{lower}–{upper}" for lower, upper in advisory["affected_ranges"]],
                "protocol_compatible": protocol_state, "setup_verified": False,
                "unverified_setup": advisory["setup"], "active_validation": False,
            })
    return {
        "desync_surface": surface,
        "desync_assessments": variants,
        "desync_version_advisories": version_advisories,
        "desync_version_match_count": sum(item["status"] == "version_match" for item in version_advisories),
        "desync_review_count": sum(item["status"] == "review" for item in variants),
        "desync_catalog_version": REQUEST_DESYNC_CATALOG_VERSION,
        "desync_method": "Safe prerequisite and version correlation only; no request-smuggling payload or connection poisoning.",
        "desync_active_validation": False,
    }


def apply_request_desync_assessment(analysis: dict) -> None:
    analysis.update(assess_request_desync(analysis))


def httpx_wappalyzer_edge_signals(output: str) -> dict:
    """Extract conservative CDN/WAF signals from httpx's WappalyzerGo JSON."""
    data = parse_httpx_json(output)
    raw_technologies = data.get("tech", [])
    if isinstance(raw_technologies, str):
        raw_technologies = [raw_technologies]
    technologies = [str(item) for item in raw_technologies if isinstance(item, str)]
    cdns: set[str] = set()
    wafs: set[str] = set()
    matches = []

    for technology in technologies:
        # httpx appends versions as `Name:1.2.3`; colons inside an ordinary
        # product name are retained unless the suffix begins with a digit.
        name = re.sub(r":\d[^:]*$", "", technology).strip()
        edge = WAPPALYZER_EDGE_TECHNOLOGIES.get(name.lower())
        if not edge:
            continue
        provider = edge["provider"]
        if edge["cdn"]:
            cdns.add(provider)
        if edge["waf"]:
            wafs.add(provider)
        matches.append({"technology": technology, "provider": provider,
                        "cdn": edge["cdn"], "waf": edge["waf"]})

    detected_name = str(data.get("cdn_name") or "").strip()
    detected_type = str(data.get("cdn_type") or "").strip().lower()
    if detected_name:
        provider = EDGE_PROVIDER_ALIASES.get(detected_name.lower(), detected_name)
        known = WAPPALYZER_EDGE_TECHNOLOGIES.get(detected_name.lower())
        if detected_type == "waf":
            wafs.add(provider)
        elif detected_type == "cdn":
            cdns.add(provider)
        elif data.get("cdn") is True:
            cdns.add(provider)
        if known:
            if known["cdn"]:
                cdns.add(known["provider"])
            if known["waf"]:
                wafs.add(known["provider"])

    return {
        "checked": bool(data), "technologies": technologies, "matches": matches,
        "cdn_providers": sorted(cdns), "waf_providers": sorted(wafs),
        "httpx_cdn_name": detected_name or None, "httpx_cdn_type": detected_type or None,
    }


def wafw00f_edge_signals(output: str, *, checked: bool) -> dict:
    """Extract a positive WAF result and provider names from wafw00f output."""
    if not checked:
        return {"checked": False, "detected": False, "providers": []}
    text = output or ""
    lower = text.lower()
    negative = any(phrase in lower for phrase in (
        "no waf detected", "no waf was detected", "seems to be behind a waf: no"
    ))
    detected = bool(text.strip()) and not negative and any(
        term in lower for term in ("is behind", "detected", "identified as")
    )
    providers: set[str] = set()
    if detected:
        patterns = (
            r"is behind\s+(?:an?\s+)?(.+?)(?:\s+\([^)]*\))?\s+WAF\b",
            r"identified as\s+(?:an?\s+)?(.+?)(?:\s+\([^)]*\))?\s+WAF\b",
        )
        for pattern in patterns:
            for match in re.finditer(pattern, text, re.I):
                candidate = match.group(1).strip(" .:-")
                if candidate.lower() in {"a", "an", "generic", "unknown"}:
                    continue
                providers.add(EDGE_PROVIDER_ALIASES.get(candidate.lower(), candidate))
    return {"checked": True, "detected": detected, "providers": sorted(providers)}


def find_verified_wordpress_versions(results: dict[str, dict]) -> list[str]:
    # Asset `?ver=` values are often package/build versions, not the WordPress
    # core release. A page can also contain unrelated text such as "WordPress
    # 1.10.2". Only use each source for the signature it can authoritatively
    # provide: WPScan's explicit finding, a feed/API generator, or meta tag.
    scanner_output = results.get("wordpress", {}).get("output", "")
    is_wpprobe_output = bool(parse_wpprobe_json(scanner_output))
    legacy_wpscan_data = {} if is_wpprobe_output else parse_wpscan_json(scanner_output)
    versions = {
        match.group(1) for match in WPSCAN_CORE_VERSION_PATTERN.finditer(scanner_output)
    } if not is_wpprobe_output else set()
    legacy_version = legacy_wpscan_data.get("version")
    if isinstance(legacy_version, dict) and re.fullmatch(r"\d+\.\d+(?:\.\d+)?", str(legacy_version.get("number", ""))):
        versions.add(str(legacy_version["number"]))
    generator_pattern = WORDPRESS_VERSION_PATTERNS[2]
    meta_generator_pattern = WORDPRESS_VERSION_PATTERNS[1]
    for source in ("wordpress_feed", "wordpress_api"):
        versions.update(match.group(1) for match in generator_pattern.finditer(results.get(source, {}).get("output", "")))
    homepage = results.get("wordpress_homepage", {}).get("output", "")
    versions.update(match.group(1) for match in meta_generator_pattern.finditer(homepage))
    login_page = results.get("wordpress_login", {}).get("output", "")
    versions.update(match.group(1) for match in meta_generator_pattern.finditer(login_page))
    opml = results.get("wordpress_opml", {}).get("output", "")
    versions.update(match.group(1) for match in WORDPRESS_OPML_VERSION_PATTERN.finditer(opml))

    # Query-string versions are accepted only when two different canonical
    # core assets agree, avoiding block-package and library version noise.
    asset_evidence: dict[str, set[str]] = {}
    for match in CORE_ASSET_VERSION_PATTERN.finditer(homepage + "\n" + login_page):
        asset_evidence.setdefault(match.group(2), set()).add(match.group(1).lower())
    versions.update(version for version, assets in asset_evidence.items() if len(assets) >= 2)
    # readme.html labels the core release as "Version X.Y.Z". That looser
    # pattern is safe only for the dedicated readme request, never tool output.
    readme_output = results.get("wordpress_readme", {}).get("output", "")
    if "wordpress" in readme_output.lower():
        versions.update(find_wordpress_versions(readme_output, readme=True))
    return sorted(versions, key=lambda item: tuple(map(int, item.split("."))))


def version_key(version: str) -> tuple[int, ...]:
    parts = tuple(int(part) for part in version.split("."))
    return parts + (0,) * (4 - len(parts))


def is_affected_wordpress_version(version: str) -> bool:
    if not re.fullmatch(r"\d+(?:\.\d+){1,2}", str(version or "")):
        return False
    candidate = version_key(version)
    return any(version_key(lower) <= candidate <= version_key(upper)
               for lower, upper in AFFECTED_WORDPRESS_RANGES)


def affected_wordpress_versions(analysis: dict) -> list[str]:
    return [version for version in (analysis.get("wordpress_versions") or [])
            if is_affected_wordpress_version(version)]


def manual_review_status(analysis: dict) -> str:
    status = analysis.get("manual_review_status")
    if status in MANUAL_REVIEW_STATUSES:
        return status
    return "vulnerable" if analysis.get("vulnerability_validated") is True else "unchecked"


def component_name(slug: str, known: dict | None = None) -> str:
    return (known or {}).get("name") or slug.replace("-", " ").replace("_", " ").title()


def _component_version(data: dict) -> str | None:
    version = data.get("version") if isinstance(data, dict) else None
    number = version.get("number") if isinstance(version, dict) else None
    return str(number) if number and re.fullmatch(r"\d+(?:\.\d+){1,3}", str(number)) else None


def _wpprobe_component_details(version_groups) -> tuple[str | None, list[dict]]:
    """Extract a component version and every WPProbe vulnerability entry."""
    if not isinstance(version_groups, list):
        return None, []
    version = None
    vulnerabilities: list[dict] = []
    seen = set()
    for group in version_groups:
        if not isinstance(group, dict):
            continue
        candidate = str(group.get("version") or "").strip()
        if version is None and re.fullmatch(COMPONENT_VERSION_PATTERN, candidate):
            version = candidate
        for severity_group in group.get("severities") or []:
            if not isinstance(severity_group, dict):
                continue
            for severity, auth_groups in severity_group.items():
                if not isinstance(auth_groups, list):
                    continue
                for auth_group in auth_groups:
                    if not isinstance(auth_group, dict):
                        continue
                    auth_type = str(auth_group.get("auth_type") or "unknown")
                    for finding in auth_group.get("vulnerabilities") or []:
                        if not isinstance(finding, dict):
                            continue
                        cve = str(finding.get("cve") or "").strip()
                        title = str(finding.get("title") or "").strip()
                        identity = (cve.lower(), title.lower())
                        if identity in seen:
                            continue
                        seen.add(identity)
                        vulnerabilities.append({
                            "cve": cve or None,
                            "cve_link": finding.get("cve_link") or None,
                            "title": title or "Untitled WPProbe finding",
                            "severity": str(severity).lower(),
                            "auth_type": auth_type,
                            "cvss_score": finding.get("cvss_score"),
                            "cvss_vector": finding.get("cvss_vector") or None,
                        })
    return version, vulnerabilities


def valid_component_slug(slug: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,127}", str(slug or ""), re.I))


def component_asset_evidence(homepage: str) -> dict[tuple[str, str], dict[str, set[str]]]:
    """Collect component asset versions without treating a lone cache key as authoritative."""
    evidence: dict[tuple[str, str], dict[str, set[str]]] = {}
    for match in COMPONENT_ASSET_PATTERN.finditer(homepage or ""):
        asset = match.group("asset")
        version_match = COMPONENT_ASSET_VERSION_PATTERN.search(asset)
        if not version_match:
            continue
        key = ("plugin" if match.group("kind").lower() == "plugins" else "theme", match.group("slug").lower())
        asset_path = asset.split("?", 1)[0].lower()
        evidence.setdefault(key, {}).setdefault(version_match.group(1), set()).add(asset_path)
    return evidence


def consensus_asset_version(evidence: dict[str, set[str]]) -> tuple[str | None, int]:
    """Require two distinct assets to agree so package/cache versions are not guessed as component versions."""
    ranked = sorted(((len(assets), version) for version, assets in evidence.items()), reverse=True)
    if not ranked or ranked[0][0] < 2:
        return None, 0
    if len(ranked) > 1 and ranked[0][0] == ranked[1][0]:
        return None, 0
    return ranked[0][1], ranked[0][0]


def parse_component_probe_version(kind: str, output: str) -> str | None:
    """Read an installed plugin readme or theme stylesheet conservatively."""
    if kind == "plugin":
        stable = re.search(rf"^\s*stable\s+tag\s*:\s*({COMPONENT_VERSION_PATTERN})\s*$", output or "", re.I | re.M)
        if stable:
            return stable.group(1)
        if "plugin name:" not in (output or "").lower() and not re.search(r"^\s*===.+===\s*$", output or "", re.M):
            return None
    elif "theme name:" not in (output or "").lower():
        return None
    match = COMPONENT_README_VERSION_PATTERN.search(output or "")
    return match.group(1) if match else None


def parse_component_probe_name(kind: str, output: str) -> str | None:
    pattern = r"^\s*===\s*(.+?)\s*===\s*$" if kind == "plugin" else r"^\s*Theme\s+Name\s*:\s*(.+?)\s*$"
    match = re.search(pattern, output or "", re.I | re.M)
    if not match:
        return None
    name = re.sub(r"<[^>]+>", "", match.group(1)).strip()
    return name[:120] if name else None


def run_component_version_probe(kind: str, slug: str, url: str) -> dict:
    """Fetch the conventional installed-version file for one detected component."""
    name = f"component_{kind}_{slug}"
    relative_path = f"wp-content/plugins/{slug}/readme.txt" if kind == "plugin" else f"wp-content/themes/{slug}/style.css"
    display_name = f"cURL / {kind} version · {slug}"
    command = [
        "curl", "--insecure", "--fail", "--max-time", "20", "--location", "--silent", "--show-error",
        "--max-filesize", "1000000", f"{url.rstrip('/')}/{relative_path}",
    ]
    started = time.monotonic()
    try:
        with COMPONENT_VERSION_SEMAPHORE:
            result = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False,
                                    env={**os.environ, "NO_COLOR": "1"})
        stdout = result.stdout.strip()
        stderr = result.stderr.strip()
        output = "\n".join(part for part in (stdout, stderr) if part)
        ok = result.returncode == 0
        expected_miss = result.returncode == 22
        return {
            "name": name, "display_name": display_name, "command": " ".join(command), "ok": ok,
            "exit_code": result.returncode, "error_type": None if ok else "exit",
            "error": None if ok else concise_error(output, f"Exited with status {result.returncode}."),
            "expected_miss": expected_miss, "duration": round(time.monotonic() - started, 2),
            "output": output[-40_000:] or "Command completed without output.",
            "component_kind": kind, "component_slug": slug,
        }
    except FileNotFoundError:
        error = "curl is not installed or is not available on PATH."
        error_type = "missing_tool"
    except subprocess.TimeoutExpired:
        error = "Component version lookup timed out after 30 seconds."
        error_type = "timeout"
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"
        error_type = "internal"
    return {
        "name": name, "display_name": display_name, "command": " ".join(command), "ok": False,
        "exit_code": None, "error_type": error_type, "error": error, "expected_miss": False,
        "duration": round(time.monotonic() - started, 2), "output": error,
        "component_kind": kind, "component_slug": slug,
    }


def find_wpscan_components(results: dict[str, dict]) -> tuple[list[dict], list[dict]]:
    """Merge WPProbe (or legacy WPScan), assets, and installed-component files."""
    scanner_output = results.get("wordpress", {}).get("output", "")
    wpprobe_data = parse_wpprobe_json(scanner_output)
    data = wpprobe_data or parse_wpscan_json(scanner_output)
    plugins: dict[str, dict] = {}
    themes: dict[str, dict] = {}

    if wpprobe_data:
        for kind, target, known_catalog in (
            ("plugins", plugins, VULNERABLE_PLUGINS),
            ("themes", themes, VULNERABLE_THEMES),
        ):
            collection = data.get(kind) or {}
            if not isinstance(collection, dict):
                continue
            for raw_slug, version_groups in collection.items():
                slug = str(raw_slug).strip().lower()
                if not valid_component_slug(slug):
                    continue
                version, vulnerabilities = _wpprobe_component_details(version_groups)
                cves = sorted({item["cve"] for item in vulnerabilities if item.get("cve")})
                known = known_catalog.get(slug)
                target[slug] = {
                    "slug": slug,
                    "name": component_name(slug, known),
                    "search_name": component_name(slug, known),
                    "version": version,
                    "source": "WPProbe",
                    "version_evidence": "WPProbe" if version else None,
                    "version_checked": bool(version),
                    "version_candidates": [],
                    "wpprobe_vulnerabilities": vulnerabilities,
                    "cves": cves,
                    "matched_cves": cves,
                    "vulnerability_source": "WPProbe Wordfence database" if vulnerabilities else None,
                }
    else:
        # Retain support for reports produced before the scanner migration.
        for slug, item in (data.get("plugins") or {}).items():
            slug = str(slug).lower()
            if isinstance(item, dict) and valid_component_slug(slug):
                known = VULNERABLE_PLUGINS.get(slug)
                version = _component_version(item)
                plugins[slug] = {
                    "slug": slug, "name": component_name(slug, known), "search_name": component_name(slug, known),
                    "version": version, "source": "WPScan (legacy)",
                    "version_evidence": "WPScan (legacy)" if version else None,
                    "version_checked": bool(version), "version_candidates": [],
                }

        main_theme = data.get("main_theme")
        if isinstance(main_theme, dict):
            slug = str(main_theme.get("slug") or "").strip().lower()
            if valid_component_slug(slug):
                known = VULNERABLE_THEMES.get(slug)
                version = _component_version(main_theme)
                themes[slug] = {
                    "slug": slug, "name": component_name(slug, known), "search_name": component_name(slug, known),
                    "version": version, "source": "WPScan (legacy)",
                    "version_evidence": "WPScan (legacy)" if version else None,
                    "version_checked": bool(version), "version_candidates": [],
                }
        for slug, item in (data.get("themes") or {}).items():
            slug = str(slug).lower()
            if isinstance(item, dict) and valid_component_slug(slug):
                known = VULNERABLE_THEMES.get(slug)
                version = _component_version(item)
                candidate = {
                    "slug": slug, "name": component_name(slug, known), "search_name": component_name(slug, known),
                    "version": version, "source": "WPScan (legacy)",
                    "version_evidence": "WPScan (legacy)" if version else None,
                    "version_checked": bool(version), "version_candidates": [],
                }
                if slug not in themes or (not themes[slug].get("version") and version):
                    themes[slug] = candidate

    homepage = results.get("wordpress_homepage", {}).get("output", "")
    for kind, slug in re.findall(r"wp-content/(plugins|themes)/([a-z0-9._-]+)", homepage, re.I):
        target = plugins if kind.lower() == "plugins" else themes
        slug = slug.lower()
        if not valid_component_slug(slug):
            continue
        known = VULNERABLE_PLUGINS.get(slug) if kind.lower() == "plugins" else VULNERABLE_THEMES.get(slug)
        target.setdefault(slug, {
            "slug": slug, "name": component_name(slug, known), "search_name": component_name(slug, known),
            "version": None, "source": "homepage asset", "version_evidence": None,
            "version_checked": False, "version_candidates": [],
        })

    asset_evidence = component_asset_evidence(homepage)
    for (kind, slug), evidence in asset_evidence.items():
        target = plugins if kind == "plugin" else themes
        component = target.get(slug)
        if not component:
            continue
        component["version_candidates"] = [
            {"version": version, "asset_count": len(assets)}
            for version, assets in sorted(evidence.items(), key=lambda item: (-len(item[1]), version_key(item[0])))
        ]
        if not component.get("version"):
            version, asset_count = consensus_asset_version(evidence)
            if version:
                component.update({
                    "version": version, "source": "homepage asset consensus",
                    "version_evidence": f"{asset_count} homepage assets agree", "version_checked": True,
                })

    for kind, target in (("plugin", plugins), ("theme", themes)):
        for slug, component in target.items():
            probe_keys = [f"component_{kind}_{slug}"]
            if kind == "plugin" and slug in VULNERABLE_PLUGINS:
                probe_keys.append(f"plugin_{slug}")
            probe = next((results[key] for key in probe_keys if key in results), None)
            if not probe:
                continue
            component["version_checked"] = True
            probed_version = parse_component_probe_version(kind, probe.get("output", "")) if probe.get("ok") else None
            probed_name = parse_component_probe_name(kind, probe.get("output", "")) if probe.get("ok") else None
            known = VULNERABLE_PLUGINS.get(slug) if kind == "plugin" else VULNERABLE_THEMES.get(slug)
            if probed_name and not known:
                component["name"] = probed_name
                component["search_name"] = probed_name
            if probed_version and not component.get("version"):
                component.update({
                    "version": probed_version,
                    "source": "plugin readme" if kind == "plugin" else "theme stylesheet",
                    "version_evidence": "installed readme.txt" if kind == "plugin" else "installed style.css",
                })
            elif not probed_version and not component.get("version"):
                component["version_lookup_error"] = (
                    "Conventional version file is not publicly accessible."
                    if probe.get("expected_miss") else probe.get("error") or "No reliable version header was found."
                )

    return list(plugins.values()), list(themes.values())


def find_plugin_versions(results: dict[str, dict]) -> list[dict]:
    """Merge targeted readmes, scanner inventory, and homepage plugin paths."""
    scanner_plugins, _ = find_wpscan_components(results)
    detected = {plugin["slug"].lower(): plugin for plugin in scanner_plugins}
    found: dict[str, dict] = {}
    for slug, plugin in VULNERABLE_PLUGINS.items():
        readme = results.get(f"plugin_{slug}", {}).get("output", "")
        readme_version = parse_component_probe_version("plugin", readme)
        fallback = detected.get(slug)
        version = readme_version or (fallback.get("version") if fallback else None)
        if not version and not fallback:
            continue
        catalog_affected = bool(version) and (
            (not plugin.get("affected_from") or version_key(version) >= version_key(plugin["affected_from"]))
            and version_key(version) <= version_key(plugin["vulnerable_through"])
        )
        wpprobe_vulnerabilities = (fallback or {}).get("wpprobe_vulnerabilities") or []
        wpprobe_cves = set((fallback or {}).get("cves") or [])
        matched_cves = sorted(wpprobe_cves.union(plugin["cves"] if catalog_affected else []))
        found[slug] = {**(fallback or {}),
            "slug": slug,
            "name": plugin["name"],
            "search_name": plugin["name"],
            "version": version,
            "vulnerable_through": plugin["vulnerable_through"],
            "cves": sorted(wpprobe_cves.union(plugin["cves"])),
            "matched_cves": matched_cves,
            "vulnerable": catalog_affected or bool(wpprobe_vulnerabilities),
            "source": "plugin readme" if readme_version else fallback["source"],
            "version_evidence": "installed readme.txt" if readme_version else fallback.get("version_evidence"),
        }
    for slug, plugin in detected.items():
        found.setdefault(slug, {
            **plugin,
            "vulnerable_through": None,
            "cves": plugin.get("cves", []),
            "matched_cves": plugin.get("matched_cves", []),
            "vulnerable": bool(plugin.get("wpprobe_vulnerabilities")),
        })
    return list(found.values())


def find_themes(results: dict[str, dict]) -> list[dict]:
    _, detected_themes = find_wpscan_components(results)
    themes = []
    for theme in detected_themes:
        known = VULNERABLE_THEMES.get(theme["slug"].lower())
        cves = set(theme.get("cves", []))
        if known:
            cves.update(known.get("cves", []))
        themes.append({
            **theme,
            "cves": sorted(cves),
            "potential": bool(known or theme.get("wpprobe_vulnerabilities")),
        })
    return themes


def run_local_version_check(url: str) -> dict:
    """Use the bundled checker only for direct-origin targets, never CDN targets."""
    try:
        result = check_wordpress_url(url, timeout=20)
        return {
            "used": True,
            "wordpress_detected": result.wordpress_detected,
            "versions": list(result.versions_detected),
            "affected": result.has_affected_version,
            "summary": result.summary,
        }
    except Exception as exc:
        return {"used": True, "wordpress_detected": False, "versions": [], "affected": False, "summary": f"Checker unavailable: {exc}"}


def run_searchsploit(query: str, timeout: int = 30, *, exact: bool = True) -> dict:
    """Run a bounded Searchsploit lookup and return display-safe fields."""
    started = time.monotonic()
    command = ["searchsploit", "-j"] + (["-e"] if exact else []) + [query]
    try:
        with SEARCHSPLOIT_SEMAPHORE:
            result = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False,
                                    env={**os.environ, "NO_COLOR": "1"})
        if result.returncode != 0:
            return {"ok": False, "query": query, "command": " ".join(command), "duration": round(time.monotonic() - started, 2),
                    "count": 0, "exploits": [], "error": (result.stderr or "Searchsploit returned an error.").strip()}
        data = json.loads(result.stdout or "{}")
        matches = data.get("RESULTS_EXPLOIT", [])
        exploits = [{
            "title": item.get("Title", "Untitled exploit"), "edb_id": item.get("EDB-ID", "—"),
            "date": item.get("Date_Published", ""), "type": item.get("Type", ""),
            "platform": item.get("Platform", ""), "codes": item.get("Codes", ""), "path": item.get("Path", ""),
        } for item in matches[:25]]
        return {"ok": True, "query": query, "command": " ".join(command), "duration": round(time.monotonic() - started, 2),
                "count": len(matches), "exploits": exploits, "error": None}
    except FileNotFoundError:
        error = "searchsploit is not installed or is not available on PATH."
    except subprocess.TimeoutExpired:
        error = f"Searchsploit timed out after {timeout} seconds."
    except (json.JSONDecodeError, OSError) as exc:
        error = f"Searchsploit output could not be read: {exc}"
    except Exception as exc:
        error = f"Searchsploit failed unexpectedly: {type(exc).__name__}: {exc}"
    return {"ok": False, "query": query, "command": " ".join(command), "duration": round(time.monotonic() - started, 2),
            "count": 0, "exploits": [], "error": error}


def searchsploit_context(kind: str, item: dict) -> str:
    label = "WordPress Plugin" if kind == "plugins" else "WordPress Theme"
    return f"{label} {item.get('search_name') or item['name']}"


def contextual_title_matches(component_name_value: str, title: str) -> bool:
    """Reject loose token collisions such as WP File Manager vs WP Filebase."""
    normalized_name = re.sub(r"[^a-z0-9]", "", component_name_value.lower())
    normalized_title = re.sub(r"[^a-z0-9]", "", title.lower())
    if normalized_name and normalized_name in normalized_title:
        return True
    name_tokens = {token for token in re.findall(r"[a-z0-9]+", component_name_value.lower()) if len(token) >= 3}
    title_tokens = set(re.findall(r"[a-z0-9]+", title.lower()))
    return bool(name_tokens) and name_tokens.issubset(title_tokens)


def merge_searchsploit_results(contextual: dict, exact_name: dict, component_name_value: str) -> dict:
    contextual_exploits = [
        exploit for exploit in contextual.get("exploits", [])
        if contextual_title_matches(component_name_value, str(exploit.get("title", "")))
    ]
    merged = []
    seen = set()
    for exploit in contextual_exploits + exact_name.get("exploits", []):
        identity = exploit.get("edb_id") if exploit.get("edb_id") not in {None, "", "—"} else exploit.get("title")
        if identity in seen:
            continue
        seen.add(identity)
        merged.append(exploit)
    errors = [item.get("error") for item in (contextual, exact_name) if not item.get("ok") and item.get("error")]
    return {
        "ok": contextual.get("ok", False) or exact_name.get("ok", False),
        "query": contextual.get("query"), "exact_name_query": exact_name.get("query"),
        "command": contextual.get("command"),
        "duration": round(contextual.get("duration", 0) + exact_name.get("duration", 0), 2),
        "count": len(merged), "exploits": merged[:25],
        "error": " · ".join(errors) if errors and not (contextual.get("ok") or exact_name.get("ok")) else None,
        "warnings": errors if contextual.get("ok") or exact_name.get("ok") else [],
    }


def title_version_applicability(title: str, detected_version: str | None) -> dict:
    """Evaluate explicit Searchsploit title constraints against one installed version."""
    if not detected_version or not re.fullmatch(COMPONENT_VERSION_PATTERN, detected_version):
        return {"applicable": None, "constraint": None, "match_type": "unknown_version"}
    detected = version_key(detected_version)
    version = COMPONENT_VERSION_PATTERN

    range_match = re.search(
        rf"(?:versions?\s+)?v?({version})\s+(?:through|to)\s+v?({version})", title, re.I
    )
    if range_match:
        lower, upper = range_match.groups()
        return {"applicable": version_key(lower) <= detected <= version_key(upper),
                "constraint": f">= {lower} and <= {upper}", "match_type": "range"}

    comparator_matches = re.findall(rf"(<=|>=|<|>)\s*v?({version})", title, re.I)
    if comparator_matches:
        checks = []
        labels = []
        for operator, boundary in comparator_matches:
            boundary_key = version_key(boundary)
            checks.append({"<": detected < boundary_key, "<=": detected <= boundary_key,
                           ">": detected > boundary_key, ">=": detected >= boundary_key}[operator])
            labels.append(f"{operator} {boundary}")
        return {"applicable": all(checks), "constraint": " and ".join(labels), "match_type": "range"}

    before = re.search(rf"\b(before|prior\s+to|below)\s+v?({version})", title, re.I)
    if before:
        boundary = before.group(2)
        return {"applicable": detected < version_key(boundary), "constraint": f"< {boundary}", "match_type": "range"}
    through = re.search(rf"\b(up\s+to|through)\s+v?({version})", title, re.I)
    if through:
        boundary = through.group(2)
        return {"applicable": detected <= version_key(boundary), "constraint": f"<= {boundary}", "match_type": "range"}
    below_after = re.search(
        rf"v?({version})\s+(?:and\s+below|or\s+earlier|and\s+earlier|or\s+lower)", title, re.I
    )
    if below_after:
        boundary = below_after.group(1)
        return {"applicable": detected <= version_key(boundary), "constraint": f"<= {boundary}", "match_type": "range"}

    title_versions = re.findall(rf"(?<![\d.])({version})(?![\d.])", title)
    if title_versions:
        applies = any(detected == version_key(candidate) for candidate in title_versions)
        return {"applicable": applies, "constraint": " or ".join(f"= {item}" for item in title_versions),
                "match_type": "exact"}
    return {"applicable": None, "constraint": None, "match_type": "unversioned"}


def classify_exploit_matches(item: dict, result: dict) -> dict:
    """Keep name hits separate from version-applicable vulnerability hits.

    Searchsploit searches exploit titles; it does not compare an installed
    component version with an affected range. We only call a hit applicable
    when our curated range marks that installed version vulnerable, or (for an
    uncurated component) the exploit title explicitly contains that version.
    """
    exploits = [{**exploit} for exploit in result.get("exploits", [])]
    name_matches = result.get("count", 0)
    version = item.get("version")
    for exploit in exploits:
        evaluation = title_version_applicability(str(exploit.get("title", "")), version)
        exploit.update({
            "version_applicable": evaluation["applicable"],
            "version_constraint": evaluation["constraint"],
            "version_match_type": evaluation["match_type"],
            "applicability_source": "Searchsploit title" if evaluation["applicable"] is not None else None,
        })
    if not name_matches:
        return {"name_matches": 0, "applicable_matches": 0, "applicability": "no_match",
                "range_applicable_matches": 0, "applicability_note": "No component-name result was found.",
                "evaluated_exploits": exploits}
    if not version:
        return {"name_matches": name_matches, "applicable_matches": 0, "applicability": "unknown",
                "range_applicable_matches": 0,
                "applicability_note": "Name match only; the installed version is unknown.",
                "evaluated_exploits": exploits}

    configured_cves = {cve.upper() for cve in item.get("cves", [])}
    for exploit in exploits:
        if exploit["version_applicable"] is True:
            continue
        exploit_cves = {match.upper() for match in re.findall(
            r"CVE-\d{4}-\d+", f"{exploit.get('codes', '')} {exploit.get('title', '')}", re.I
        )}
        explicit_range_excludes = (
            exploit.get("version_match_type") == "range" and exploit.get("version_applicable") is False
        )
        if item.get("vulnerable") and configured_cves.intersection(exploit_cves) and not explicit_range_excludes:
            exploit["version_applicable"] = True
            exploit["applicability_source"] = "configured CVE range"

    applicable = [exploit for exploit in exploits if exploit.get("version_applicable") is True]
    range_applicable = [
        exploit for exploit in applicable if exploit.get("version_match_type") == "range"
    ]
    explicitly_excluded = any(exploit.get("version_applicable") is False for exploit in exploits)
    if applicable:
        note = (f"{len(range_applicable)} Searchsploit title range"
                f"{'s include' if len(range_applicable) != 1 else ' includes'} detected version {version}."
                if range_applicable else f"{len(applicable)} result{'s apply' if len(applicable) != 1 else ' applies'} to detected version {version}.")
        applicability = "applicable"
    elif explicitly_excluded or (item.get("vulnerable_through") and not item.get("vulnerable")):
        note = f"The returned title ranges or configured advisory do not include detected version {version}."
        applicability = "not_applicable"
    else:
        note = f"Name match only; no explicit title range could verify detected version {version}."
        applicability = "unverified"
    return {
        "name_matches": name_matches, "applicable_matches": len(applicable),
        "range_applicable_matches": len(range_applicable), "applicability": applicability,
        "applicability_note": note, "evaluated_exploits": exploits,
    }


def search_exploits_for_plugins_and_themes(plugins: list[dict], themes: list[dict]) -> dict:
    """Search exact detected component names with global and per-target limits."""
    started = time.monotonic()
    jobs = [("plugins", item) for item in plugins] + [("themes", item) for item in themes]
    selected = jobs[:MAX_SEARCHSPLOIT_LOOKUPS]
    requested_queries = sum(2 + bool(item.get("version")) for _, item in jobs)
    selected_queries = sum(2 + bool(item.get("version")) for _, item in selected)
    output = {"plugins": {}, "themes": {}, "usage": {
        "requested": requested_queries, "executed": selected_queries,
        "skipped": requested_queries - selected_queries,
        "components_checked": len(selected), "max_components_per_target": MAX_SEARCHSPLOIT_LOOKUPS,
        "workers": SEARCHSPLOIT_WORKERS,
    }}

    def lookup(kind: str, item: dict) -> tuple[str, dict, dict, dict | None]:
        component_search_name = item.get("search_name") or item["name"]
        context_query = searchsploit_context(kind, item)
        contextual_result = run_searchsploit(context_query, exact=False)
        exact_name_result = run_searchsploit(component_search_name)
        result = merge_searchsploit_results(contextual_result, exact_name_result, component_search_name)
        version_result = None
        if item.get("version"):
            version_result = run_searchsploit(f"{context_query} {item['version']}", exact=False)
            version_result["exploits"] = [
                exploit for exploit in version_result.get("exploits", [])
                if contextual_title_matches(component_search_name, str(exploit.get("title", "")))
            ]
            version_result["count"] = len(version_result["exploits"])
        return kind, item, result, version_result

    with ThreadPoolExecutor(max_workers=min(SEARCHSPLOIT_WORKERS, len(selected) or 1)) as executor:
        futures = {executor.submit(lookup, kind, item): (kind, item) for kind, item in selected}
        for future in as_completed(futures):
            kind, item = futures[future]
            try:
                _, _, result, version_result = future.result()
            except Exception as exc:
                result = {"query": item["name"], "ok": False, "error": f"Lookup worker failed: {type(exc).__name__}: {exc}",
                          "duration": 0, "count": 0, "exploits": []}
                version_result = None
            classification = classify_exploit_matches(item, result)
            evaluated_exploits = classification.pop("evaluated_exploits")
            output[kind][item["slug"]] = {
                "name": item["name"], "version": item.get("version"), "query": result["query"],
                "exact_name_query": result.get("exact_name_query"),
                "ok": result["ok"], "error": result["error"], "query_warnings": result.get("warnings", []),
                "duration": result["duration"],
                "version_query": version_result["query"] if version_result else None,
                "version_query_ok": version_result["ok"] if version_result else None,
                "version_query_error": version_result["error"] if version_result else None,
                "version_query_matches": version_result["count"] if version_result else 0,
                "version_query_exploits": version_result["exploits"] if version_result else [],
                # `exploits_found` remains the raw name-hit count for backwards
                # compatibility. Filters and vulnerability totals use the
                # explicit `applicable_matches` value below.
                "exploits_found": result["count"], "exploits": evaluated_exploits,
                **classification,
            }
    output["usage"]["duration"] = round(time.monotonic() - started, 2)
    output["usage"]["errors"] = sum(
        (not item["ok"]) + (item["version_query_ok"] is False)
        for kind in ("plugins", "themes") for item in output[kind].values()
    )
    return output


def apply_searchsploit_applicability(plugins: list[dict], themes: list[dict], exploit_search: dict) -> None:
    """Promote a component to vulnerable only when a result applies to its detected version."""
    for kind, items, flag in (("plugins", plugins, "vulnerable"), ("themes", themes, "potential")):
        matches = exploit_search.get(kind, {})
        for item in items:
            result = matches.get(item.get("slug"), {})
            applicable = result.get("applicable_matches", 0)
            if not applicable:
                continue
            item[flag] = True
            item.setdefault("matched_cves", [])
            item["searchsploit_vulnerable"] = True
            item["searchsploit_applicable_matches"] = applicable
            item["vulnerability_source"] = "Searchsploit title range matched detected version"


def analyze(
    results: dict[str, dict], url: str | None = None, *, run_wordpress_checks: bool = True
) -> dict:
    def tool_ok(name: str) -> bool:
        item = results.get(name)
        return bool(item) and item.get("ok", True) is True

    combined = "\n".join(
        item.get("output", "") for item in results.values() if item.get("ok", True) is True
    )
    versions = find_verified_wordpress_versions(results) if run_wordpress_checks else []
    plugins = find_plugin_versions(results) if run_wordpress_checks else []
    themes = find_themes(results) if run_wordpress_checks else []
    if run_wordpress_checks:
        exploit_search = search_exploits_for_plugins_and_themes(plugins, themes)
        apply_searchsploit_applicability(plugins, themes, exploit_search)
    else:
        exploit_search = {"plugins": {}, "themes": {}, "usage": {
            "requested": 0, "executed": 0, "skipped": 0, "components_checked": 0,
            "workers": 0, "duration": 0, "errors": 0, "disabled": True,
        }}
    vulnerable_themes = [theme for theme in themes if theme["potential"]]

    httpx_edge = httpx_wappalyzer_edge_signals(
        results.get("httpx", {}).get("output", "") if tool_ok("httpx") else ""
    )
    wafw00f_edge = wafw00f_edge_signals(
        results.get("waf", {}).get("output", ""), checked=tool_ok("waf")
    )
    waf_providers = sorted(set(httpx_edge["waf_providers"] + wafw00f_edge["providers"]))
    waf_detected = wafw00f_edge["detected"] or bool(httpx_edge["waf_providers"])

    lower = combined.lower()
    cdn_signals = {
        "Cloudflare": ("cloudflare", "cf-ray"),
        "Fastly": ("fastly", "x-served-by"),
        "Akamai": ("akamai", "akamai-ghost"),
        "Amazon CloudFront": ("cloudfront", "x-amz-cf-"),
        "Google Cloud CDN": ("google frontend", "x-goog-"),
        "Bunny CDN": ("bunnycdn", "b-cdn"),
        "Sucuri": ("sucuri", "x-sucuri"),
        "Imperva": ("imperva", "incapsula"),
    }
    passive_cdns = [
        name for name, signals in cdn_signals.items() if any(signal in lower for signal in signals)
    ]
    header_lower = results.get("headers", {}).get("output", "").lower() if tool_ok("headers") else ""
    header_cdns = [
        name for name, signals in cdn_signals.items() if any(signal in header_lower for signal in signals)
    ]
    cdns = sorted(set(httpx_edge["cdn_providers"]).union(passive_cdns))
    version_check = {"used": False, "wordpress_detected": False, "versions": [], "affected": False,
                     "summary": "WordPress checks were disabled for this scan." if not run_wordpress_checks
                     else "Skipped because a CDN was detected." if cdns else "No target URL supplied."}
    if run_wordpress_checks and not cdns and url:
        version_check = run_local_version_check(url)
        versions = sorted(set(versions).union(version_check["versions"]), key=lambda item: tuple(map(int, item.split("."))))
    target_matches = [version for version in versions if is_affected_wordpress_version(version)]

    header_output = results.get("headers", {}).get("output", "") if tool_ok("headers") else ""
    security_headers_checked = bool(header_output.strip())
    header_names = {
        line.split(":", 1)[0].strip().lower()
        for line in header_output.splitlines() if ":" in line
    }
    header_values = {
        line.split(":", 1)[0].strip().lower(): line.split(":", 1)[1].strip() if ":" in line else ""
        for line in header_output.splitlines() if ":" in line
    }
    recommended_headers = {
        "strict-transport-security": "HSTS",
        "content-security-policy": "CSP",
        "x-content-type-options": "X-Content-Type-Options",
        "x-frame-options": "X-Frame-Options",
        "referrer-policy": "Referrer-Policy",
        "permissions-policy": "Permissions-Policy",
    }
    missing_headers = [
        label for header, label in recommended_headers.items() if header not in header_names
    ] if security_headers_checked else []
    hsts_detected = "strict-transport-security" in header_names

    alt_svc_header = header_values.get("alt-svc", "").lower()
    http3_advertised = "h3" in alt_svc_header
    server_identity = detect_server_identity(
        header_output,
        results.get("httpx", {}).get("output", "") if tool_ok("httpx") else "",
        results.get("technology", {}).get("output", "") if tool_ok("technology") else "",
    )
    protocol_identity = detect_communication_protocol(
        header_output,
        results.get("httpx", {}).get("output", "") if tool_ok("httpx") else "",
        results,
    )
    http3_compatible = any(
        item.get("family") == "HTTP/3" and item.get("supported") is True
        for item in protocol_identity["protocol_compatibility"]
    )
    http3_supported = http3_compatible or http3_advertised
    server_dos_assessments = assess_server_dos({**server_identity, **protocol_identity})

    wordpress_sources = "\n".join(
        results.get(name, {}).get("output", "")
        for name in ("wordpress_homepage", "wordpress_feed", "wordpress_api", "wordpress_login",
                     "wordpress_opml", "wordpress_readme", "technology", "httpx")
        if tool_ok(name)
    ).lower()
    wordpress_scanner_data = parse_wordpress_scanner_json(results.get("wordpress", {}).get("output", ""))
    wordpress_detected = bool(versions) or version_check["wordpress_detected"] or bool(
        (wordpress_scanner_data.get("plugins") or {})
        or wordpress_scanner_data.get("main_theme")
        or (wordpress_scanner_data.get("themes") or {})
    ) or any(signal in wordpress_sources for signal in (
        "wp-content", "wp-includes", "wordpress.org/?v=", "wordpress[", '"wp/v2"', "id=\"loginform\""
    ))
    robots_output = results.get("robots", {}).get("output", "")
    robots_found = tool_ok("robots") and bool(robots_output.strip()) and "404 not found" not in robots_output.lower()
    xmlrpc_output = results.get("xmlrpc", {}).get("output", "").lower()
    xmlrpc_accessible = tool_ok("xmlrpc") and any(marker in xmlrpc_output for marker in (
        "<methodresponse", "xml-rpc server accepts post requests", "system.listmethods",
    ))
    dns_records = [
        line.strip() for line in results.get("dns", {}).get("output", "").splitlines()
        if tool_ok("dns") and line.strip() and not line.startswith(";")
    ]
    reachable = any(
        tool_ok(name) for name in ("headers", "wordpress_homepage", "wordpress", "waf", "technology")
    ) or (tool_ok("httpx") and bool(results.get("httpx", {}).get("output", "").strip()))
    # A negative edge claim requires both engines to have completed. Positive
    # single-source findings are retained but explicitly marked unconfirmed.
    edge_checked = reachable and httpx_edge["checked"] and wafw00f_edge["checked"]
    edge_detection_sources = []
    if httpx_edge["checked"]:
        edge_detection_sources.append("httpx + WappalyzerGo")
    if tool_ok("waf"):
        edge_detection_sources.append("wafw00f")
    if tool_ok("headers"):
        edge_detection_sources.append("response headers")
    positive_sources = []
    if httpx_edge["cdn_providers"] or httpx_edge["waf_providers"]:
        positive_sources.append("httpx + WappalyzerGo")
    if wafw00f_edge["detected"]:
        positive_sources.append("wafw00f")
    if header_cdns:
        positive_sources.append("response headers")
    if len(positive_sources) >= 2:
        edge_confidence = "confirmed"
        edge_confidence_reason = f"Confirmed by {', '.join(positive_sources)}."
    elif positive_sources:
        edge_confidence = "single_source"
        edge_confidence_reason = f"Detected only by {positive_sources[0]}; the second engine did not confirm it."
    elif edge_checked:
        edge_confidence = "negative_consensus"
        edge_confidence_reason = "httpx/WappalyzerGo and wafw00f both completed without an edge signal."
    else:
        edge_confidence = "incomplete"
        edge_confidence_reason = "Both edge engines did not complete, so absence of protection is not asserted."
    waf_engine_agreement = (
        "agree" if httpx_edge["checked"] and wafw00f_edge["checked"]
        and bool(httpx_edge["waf_providers"]) == wafw00f_edge["detected"]
        else "disagree" if httpx_edge["checked"] and wafw00f_edge["checked"]
        else "incomplete"
    )
    unshielded = edge_checked and not waf_detected and not cdns
    proxy_header_evidence = [
        {"name": name, "value": header_values[name][:180]}
        for name in PROXY_EVIDENCE_HEADERS if header_values.get(name)
    ]
    desync_analysis = assess_request_desync({
        **server_identity, **protocol_identity,
        "cdn_detected": bool(cdns), "waf_detected": waf_detected,
        "proxy_header_evidence": proxy_header_evidence,
        "response_connection_header": header_values.get("connection"),
    })
    risk_score = min(
        100,
        (35 if target_matches else 0)
        + min(len([plugin for plugin in plugins if plugin["vulnerable"]]) * 25, 50)
        + (10 if xmlrpc_accessible else 0)
        + (20 if unshielded else 0)
        + (15 if edge_checked and not cdns else 0)
        + min(len(missing_headers) * 5, 25)
        + min(desync_analysis["desync_version_match_count"] * 10, 20)
        + (5 if tool_ok("robots") and not robots_found else 0),
    ) if reachable else 0

    return {
        "analysis_version": ANALYSIS_VERSION,
        "wordpress_checks_enabled": run_wordpress_checks,
        "wordpress_versions": versions,
        "target_version_matches": target_matches,
        "target_version_detected": bool(target_matches),
        "wordpress_version_check": version_check,
        "waf_detected": waf_detected,
        "waf_providers": waf_providers,
        "wafw00f_providers": wafw00f_edge["providers"],
        "waf_engine_agreement": waf_engine_agreement,
        "cdn_detected": bool(cdns),
        "cdn_providers": cdns,
        "wappalyzer_technologies": httpx_edge["technologies"],
        "wappalyzer_edge_matches": httpx_edge["matches"],
        "edge_detection_sources": edge_detection_sources,
        "edge_confidence": edge_confidence,
        "edge_confidence_reason": edge_confidence_reason,
        "edge_checked": edge_checked,
        "unshielded": unshielded,
        "proxy_header_evidence": proxy_header_evidence,
        "response_connection_header": header_values.get("connection"),
        "reachable": reachable,
        "wordpress_detected": wordpress_detected,
        "plugins_detected": plugins,
        "themes_detected": themes,
        "vulnerable_plugins": [plugin for plugin in plugins if plugin["vulnerable"]],
        "potentially_vulnerable_themes": vulnerable_themes,
        "plugin_exploits": exploit_search["plugins"],
        "theme_exploits": exploit_search["themes"],
        "searchsploit_usage": exploit_search["usage"],
        "missing_security_headers": missing_headers,
        "security_headers_checked": security_headers_checked,
        "security_headers_present": len(recommended_headers) - len(missing_headers),
        "security_headers_total": len(recommended_headers),
        "robots_found": robots_found,
        "dns_records": dns_records,
        "hsts_enabled": hsts_detected,
        "http3_supported": http3_supported,
        "http3_compatible": http3_compatible,
        "http3_advertised": http3_advertised,
        **server_identity,
        **protocol_identity,
        "server_dos_assessments": server_dos_assessments,
        "server_dos_affected_count": sum(item["status"] == "affected" for item in server_dos_assessments),
        "server_dos_review_count": sum(item["status"] == "review" for item in server_dos_assessments),
        "server_dos_catalog_version": SERVER_DOS_CATALOG_VERSION,
        "server_dos_method": "Passive server-version and confirmed protocol-compatibility correlation; no DoS traffic sent.",
        **desync_analysis,
        "xmlrpc_accessible": xmlrpc_accessible,
        "risk_score": risk_score,
    }


class ArchiveRecoveryRequired(RuntimeError):
    pass


def backup_paths(primary: Path) -> tuple[Path, Path]:
    # Tests patch the primary into a temporary directory; keep their backups
    # isolated there instead of touching the user's real backup store.
    directory = BACKUP_DIR if primary.parent == BASE_DIR else primary.parent / ".reconline-backups"
    return directory / f"{primary.name}.last-good", directory / f"{primary.name}.previous"


def archive_database_path(primary: Path) -> Path:
    # Keep patched test archives self-contained and keep the real database
    # outside the gocryptfs mount that contains the human-readable JSON mirror.
    if primary.parent == BASE_DIR:
        return ARCHIVE_DB_FILE
    return primary.parent / ".reconline-backups" / "archive.sqlite3"


def read_json_object(path: Path) -> dict | None:
    try:
        if not path.is_file() or path.stat().st_size == 0:
            return None
        with path.open("r", encoding="utf-8") as source:
            value = json.load(source)
        return value if isinstance(value, dict) else None
    except (OSError, json.JSONDecodeError, UnicodeError):
        return None


def valid_report_payload(path: Path) -> dict | None:
    payload = read_json_object(path)
    return payload if payload is not None and isinstance(payload.get("reports"), list) else None


def storage_state(path: Path, validator=read_json_object) -> str:
    try:
        if not path.exists():
            return "missing"
        if path.stat().st_size == 0:
            return "empty"
        return "valid" if validator(path) is not None else "invalid"
    except OSError:
        return "unavailable"


def fsync_directory(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def ensure_storage_reserve(directory: Path, estimated_write: int = 0) -> None:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    required = MIN_STORAGE_RESERVE_BYTES + max(estimated_write, 16 * 1024 * 1024)
    free = shutil.disk_usage(directory).free
    if free < required:
        raise OSError(
            f"Storage write refused: {free // (1024 * 1024)} MiB free; "
            f"at least {required // (1024 * 1024)} MiB is required to preserve the last-good copy."
        )


def disk_usage_for(path: Path):
    candidate = path
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent
    return shutil.disk_usage(candidate)


def atomic_json_write(path: Path, payload: dict, *, estimated_write: int = 0) -> None:
    ensure_storage_reserve(path.parent, estimated_write)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as temporary:
            temporary_path = Path(temporary.name)
            json.dump(payload, temporary, separators=(",", ":"))
            temporary.flush()
            os.fsync(temporary.fileno())
        if temporary_path.stat().st_size == 0:
            raise OSError("The atomic JSON temporary file was unexpectedly empty.")
        remaining = shutil.disk_usage(path.parent).free
        if remaining < MIN_STORAGE_RESERVE_BYTES:
            raise OSError(
                "The JSON write was not committed because it would consume the emergency "
                f"storage reserve ({remaining // (1024 * 1024)} MiB remains)."
            )
        os.chmod(temporary_path, 0o600)
        temporary_path.replace(path)
        fsync_directory(path.parent)
    except Exception:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise


def atomic_file_copy(source: Path, destination: Path) -> None:
    ensure_storage_reserve(destination.parent, source.stat().st_size)
    temporary_path = None
    try:
        with source.open("rb") as input_file, tempfile.NamedTemporaryFile(
            mode="wb", dir=destination.parent, prefix=f".{destination.name}.",
            suffix=".tmp", delete=False,
        ) as output_file:
            temporary_path = Path(output_file.name)
            shutil.copyfileobj(input_file, output_file, length=1024 * 1024)
            output_file.flush()
            os.fsync(output_file.fileno())
        if temporary_path.stat().st_size != source.stat().st_size:
            raise OSError("The last-good backup copy is incomplete.")
        remaining = shutil.disk_usage(destination.parent).free
        if remaining < MIN_STORAGE_RESERVE_BYTES:
            raise OSError(
                "The backup was not committed because it would consume the emergency "
                f"storage reserve ({remaining // (1024 * 1024)} MiB remains)."
            )
        os.chmod(temporary_path, 0o600)
        temporary_path.replace(destination)
        fsync_directory(destination.parent)
    except Exception:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
        raise


def archive_database_state(path: Path) -> str:
    if not path.exists():
        return "missing"
    try:
        if path.stat().st_size == 0:
            return "empty"
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
        try:
            row = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'reports'"
            ).fetchone()
            if row is None:
                return "invalid"
            connection.execute("SELECT id, payload FROM reports LIMIT 1").fetchone()
            return "valid"
        finally:
            connection.close()
    except (OSError, sqlite3.Error):
        return "invalid"


def open_archive_database(path: Path) -> sqlite3.Connection:
    ensure_storage_reserve(path.parent, 16 * 1024 * 1024)
    existed = path.exists()
    connection = sqlite3.connect(path, timeout=30)
    try:
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA busy_timeout=30000")
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                payload TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS reports_timestamp_idx ON reports(timestamp DESC)"
        )
        connection.commit()
        if not existed:
            os.chmod(path, 0o600)
            fsync_directory(path.parent)
        return connection
    except Exception:
        connection.close()
        raise


def save_report_records(reports: list[dict]) -> None:
    if not reports:
        # Creating an empty, valid database is itself a durable initialization.
        connection = open_archive_database(archive_database_path(SCAN_LOG_FILE))
        connection.close()
        return
    path = archive_database_path(SCAN_LOG_FILE)
    connection = open_archive_database(path)
    try:
        now = datetime.now().astimezone().isoformat()
        rows = []
        for report in reports:
            report_id = report.get("id")
            timestamp = report.get("timestamp")
            if not isinstance(report_id, str) or not isinstance(timestamp, str):
                continue
            rows.append((
                report_id,
                timestamp,
                json.dumps(report, separators=(",", ":")),
                now,
            ))
        connection.executemany(
            """
            INSERT INTO reports (id, timestamp, payload, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                timestamp = excluded.timestamp,
                payload = excluded.payload,
                updated_at = excluded.updated_at
            """,
            rows,
        )
        connection.commit()
        remaining = shutil.disk_usage(path.parent).free
        if remaining < MIN_STORAGE_RESERVE_BYTES:
            raise OSError(
                "The archive database reached the emergency storage reserve after commit; "
                "new scans will remain paused."
            )
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def load_database_reports() -> list[dict] | None:
    path = archive_database_path(SCAN_LOG_FILE)
    if archive_database_state(path) != "valid":
        return None
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
        try:
            rows = connection.execute(
                "SELECT payload FROM reports ORDER BY timestamp DESC"
            ).fetchall()
        finally:
            connection.close()
        reports = []
        for (payload,) in rows:
            value = json.loads(payload)
            if isinstance(value, dict):
                reports.append(value)
        return reports
    except (OSError, sqlite3.Error, json.JSONDecodeError, TypeError):
        return None


def archive_storage_health() -> dict:
    last_good, previous = backup_paths(SCAN_LOG_FILE)
    database = archive_database_path(SCAN_LOG_FILE)
    primary_state = storage_state(SCAN_LOG_FILE, valid_report_payload)
    database_state = archive_database_state(database)
    backup_states = {
        "last_good": storage_state(last_good, valid_report_payload),
        "previous": storage_state(previous, valid_report_payload),
    }
    recoverable = database_state == "valid" or "valid" in backup_states.values()
    return {
        "primary": primary_state,
        "database": database_state,
        "database_path": str(database),
        "last_good_backup": backup_states["last_good"],
        "previous_backup": backup_states["previous"],
        "backup_directory": str(last_good.parent),
        "recovery_required": primary_state in {"empty", "invalid", "unavailable"} and not recoverable,
        "using_database": database_state == "valid",
        "using_backup": primary_state != "valid" and "valid" in backup_states.values(),
    }


def load_stored_reports() -> list[dict]:
    last_good, previous = backup_paths(SCAN_LOG_FILE)
    candidates = []
    for path in (SCAN_LOG_FILE, last_good, previous):
        payload = valid_report_payload(path)
        if payload is not None:
            try:
                modified = path.stat().st_mtime_ns
            except OSError:
                modified = 0
            candidates.append((modified, path == SCAN_LOG_FILE, payload))
    selected_reports = []
    if candidates:
        # Prefer the newest durable valid copy. The primary wins exact timestamp ties.
        _, _, selected = max(candidates, key=lambda item: (item[0], item[1]))
        selected_reports = selected["reports"]

    database_reports = load_database_reports()
    if database_reports is None:
        return selected_reports
    # SQLite rows are committed independently before the large JSON mirror is
    # replaced. Merge older mirror-only rows during migration; database rows
    # win for matching IDs so manual-review updates survive a sudden reboot.
    database_ids = {
        report.get("id") for report in database_reports if isinstance(report.get("id"), str)
    }
    merged = database_reports + [
        report for report in selected_reports if report.get("id") not in database_ids
    ]
    return sorted(
        merged,
        key=lambda report: str(report.get("timestamp") or ""),
        reverse=True,
    )


def store_scan_report(scans: list[dict], summary: dict, invalid: list[dict]) -> dict:
    """Persist a compact report, excluding unbounded raw tool output."""
    for scan in scans:
        # A lead ID stays with a target when it is later upgraded from a fast
        # surface scan to the opt-in WordPress deep check.
        scan.setdefault("lead_id", uuid.uuid4().hex[:12])
    report = {
        "id": uuid.uuid4().hex[:12],
        "timestamp": datetime.now().astimezone().isoformat(),
        "summary": summary,
        "invalid": invalid,
        "scans": [
            {"lead_id": scan["lead_id"], "url": scan["url"], "analysis": scan["analysis"]}
            for scan in scans
        ],
    }

    with LOG_LOCK:
        reports = load_stored_reports()
        reports.insert(0, report)
        save_stored_reports(reports, changed_reports=[report])
    return report


def save_stored_reports(
    reports: list[dict], *, changed_reports: list[dict] | None = None
) -> None:
    payload = {"version": 2, "reports": reports}
    last_good, previous = backup_paths(SCAN_LOG_FILE)
    health = archive_storage_health()
    if health["recovery_required"]:
        raise ArchiveRecoveryRequired(
            "The archive is empty or corrupt and has no valid last-good backup. "
            "New writes are blocked until recovery completes."
        )

    database = archive_database_path(SCAN_LOG_FILE)
    if archive_database_state(database) != "valid":
        save_report_records(reports)
    elif changed_reports:
        save_report_records(changed_reports)

    current_payload = valid_report_payload(SCAN_LOG_FILE)
    current_size = SCAN_LOG_FILE.stat().st_size if current_payload is not None else 0
    valid_backup = valid_report_payload(last_good)
    backup_due = (
        valid_backup is None
        or time.time() - last_good.stat().st_mtime >= 300
    )
    if current_payload is not None and backup_due:
        if valid_backup is not None:
            atomic_file_copy(last_good, previous)
        atomic_file_copy(SCAN_LOG_FILE, last_good)

    estimated = max(current_size, last_good.stat().st_size if last_good.exists() else 0)
    atomic_json_write(SCAN_LOG_FILE, payload, estimated_write=estimated)
    # Seed the independent full-disk-encrypted backup on the first successful
    # write. Later saves refresh it at most every five minutes.
    if valid_report_payload(last_good) is None:
        atomic_file_copy(SCAN_LOG_FILE, last_good)


def default_queue_state() -> dict:
    return {"version": 1, "pending": [], "paused": True, "concurrency": 6,
            "authorized": False, "run_wordpress_checks": False,
            "force_rescan_urls": [],
            "saved_at": None, "client_saved_at": None}


def sanitize_queue_state(data: dict) -> dict:
    default = default_queue_state()
    try:
        pending = [item for item in data.get("pending", []) if isinstance(item, str)]
        pending_set = set(pending)
        force_rescan_urls = [
            item for item in data.get("force_rescan_urls", [])
            if isinstance(item, str) and item in pending_set
        ] if data.get("run_wordpress_checks") is True else []
        return {
            "version": 1, "pending": pending, "paused": bool(data.get("paused", True)),
            "concurrency": max(1, min(MAX_ACTIVE_TARGETS, int(data.get("concurrency", 6)))),
            "authorized": data.get("authorized") is True,
            "run_wordpress_checks": data.get("run_wordpress_checks") is True,
            "force_rescan_urls": force_rescan_urls,
            "saved_at": data.get("saved_at"),
            "client_saved_at": data.get("client_saved_at"),
        }
    except (TypeError, ValueError):
        return default


def load_queue_store() -> dict:
    """Load all browser scan sessions, migrating the former global queue as legacy."""
    last_good, previous = backup_paths(QUEUE_STATE_FILE)
    candidates = []
    for path in (QUEUE_STATE_FILE, last_good, previous):
        data = read_json_object(path)
        if data is not None and (isinstance(data.get("pending"), list)
                                 or isinstance(data.get("sessions"), dict)):
            try:
                modified = path.stat().st_mtime_ns
            except OSError:
                modified = 0
            candidates.append((modified, path == QUEUE_STATE_FILE, data))
    if not candidates:
        return {"version": 2, "sessions": {}}
    _, _, data = max(candidates, key=lambda item: (item[0], item[1]))
    if isinstance(data.get("sessions"), dict):
        sessions = {
            session_id: sanitize_queue_state(state)
            for session_id, state in data["sessions"].items()
            if isinstance(session_id, str) and isinstance(state, dict)
        }
        return {"version": 2, "sessions": sessions}
    return {"version": 2, "sessions": {"legacy": sanitize_queue_state(data)}}


def load_queue_state(session_id: str | None = None) -> dict:
    store = load_queue_store()
    if session_id:
        if session_id == DEFAULT_TARGET_CLASS_ID and session_id not in store["sessions"]:
            return store["sessions"].get("legacy", default_queue_state())
        return store["sessions"].get(session_id, default_queue_state())
    if "legacy" in store["sessions"]:
        return store["sessions"]["legacy"]
    if len(store["sessions"]) == 1:
        return next(iter(store["sessions"].values()))
    return default_queue_state()


def all_queue_states() -> list[dict]:
    return list(load_queue_store()["sessions"].values())


def save_queue_state(state: dict, session_id: str | None = None) -> None:
    if session_id:
        store = load_queue_store()
        if session_id == DEFAULT_TARGET_CLASS_ID:
            # The pre-class global queue is the original avail queue.
            store["sessions"].pop("legacy", None)
        if state.get("pending"):
            store["sessions"][session_id] = sanitize_queue_state(state)
        else:
            store["sessions"].pop(session_id, None)
        payload = store
    else:
        # Compatibility for API clients that predate session-scoped queues.
        payload = sanitize_queue_state(state)
    last_good, previous = backup_paths(QUEUE_STATE_FILE)
    if read_json_object(last_good) is not None:
        atomic_file_copy(last_good, previous)
    atomic_json_write(last_good, payload, estimated_write=256 * 1024)
    atomic_json_write(QUEUE_STATE_FILE, payload, estimated_write=256 * 1024)


def target_classes_path() -> Path:
    """Keep tests and alternate archives from writing into the live class file."""
    if SCAN_LOG_FILE.parent == BASE_DIR:
        return TARGET_CLASSES_FILE
    return SCAN_LOG_FILE.parent / "target_classes.json"


def load_target_classes() -> dict:
    """Load URL sections. Unassigned and legacy URLs always belong to avail."""
    data = read_json_object(target_classes_path()) or {}
    classes = [{"id": DEFAULT_TARGET_CLASS_ID, "name": "avail"}]
    seen_ids = {DEFAULT_TARGET_CLASS_ID}
    seen_names = {"avail"}
    for item in data.get("classes", []):
        if not isinstance(item, dict):
            continue
        class_id = str(item.get("id") or "").strip()
        name = str(item.get("name") or "").strip()
        if (not class_id or not name or len(name) > 40 or class_id in seen_ids
                or name.casefold() in seen_names):
            continue
        classes.append({"id": class_id, "name": name})
        seen_ids.add(class_id)
        seen_names.add(name.casefold())
    assignments = {
        str(url): str(class_id)
        for url, class_id in (data.get("assignments") or {}).items()
        if isinstance(url, str) and class_id in seen_ids and class_id != DEFAULT_TARGET_CLASS_ID
    }
    return {"version": 1, "classes": classes, "assignments": assignments}


def save_target_classes(state: dict) -> None:
    atomic_json_write(target_classes_path(), state, estimated_write=1024 * 1024)


def target_class_id(url: str, state: dict) -> str:
    return state.get("assignments", {}).get(url, DEFAULT_TARGET_CLASS_ID)


def load_wordpress_queue_state() -> dict:
    """Load the durable queue of fast-scan leads awaiting WordPress checks."""
    default = {"version": 1, "pending": [], "saved_at": None}
    last_good, previous = backup_paths(WORDPRESS_QUEUE_STATE_FILE)
    candidates = []
    for path in (WORDPRESS_QUEUE_STATE_FILE, last_good, previous):
        data = read_json_object(path)
        if data is not None and isinstance(data.get("pending"), list):
            try:
                modified = path.stat().st_mtime_ns
            except OSError:
                modified = 0
            candidates.append((modified, path == WORDPRESS_QUEUE_STATE_FILE, data))
    if not candidates:
        return default
    _, _, data = max(candidates, key=lambda item: (item[0], item[1]))
    pending = []
    seen = set()
    for item in data.get("pending", []):
        if not isinstance(item, dict):
            continue
        lead_id, url = item.get("lead_id"), item.get("url")
        if not isinstance(lead_id, str) or not isinstance(url, str) or lead_id in seen:
            continue
        try:
            pending.append({"lead_id": lead_id, "url": normalize_url(url)})
            seen.add(lead_id)
        except (ValueError, UnicodeError):
            continue
    return {"version": 1, "pending": pending, "saved_at": data.get("saved_at")}


def save_wordpress_queue_state(state: dict) -> None:
    state = {**state, "version": 1, "saved_at": datetime.now().astimezone().isoformat()}
    last_good, previous = backup_paths(WORDPRESS_QUEUE_STATE_FILE)
    if read_json_object(last_good) is not None:
        atomic_file_copy(last_good, previous)
    atomic_json_write(last_good, state, estimated_write=256 * 1024)
    atomic_json_write(WORDPRESS_QUEUE_STATE_FILE, state, estimated_write=256 * 1024)


def filtered_reports(reports: list[dict], args) -> list[dict]:
    filter_name = args.get("filter", "all")
    allowed_filters = {"all", "high", "unshielded", "wordpress", "monitored"}
    if filter_name not in allowed_filters:
        filter_name = "all"

    def matches(report: dict) -> bool:
        summary = report.get("summary", {})
        if filter_name == "high":
            return summary.get("average_risk", 0) >= 50
        if filter_name == "unshielded":
            return summary.get("unshielded", 0) > 0
        if filter_name == "wordpress":
            return summary.get("wordpress", 0) > 0
        if filter_name == "monitored":
            return any(affected_wordpress_versions(scan.get("analysis", {}))
                       for scan in report.get("scans", []))
        return True

    matching = [report for report in reports if matches(report)]
    try:
        limit = max(1, int(args.get("limit", 20)))
    except (TypeError, ValueError):
        limit = 20
    return matching[:limit]


def latest_stored_targets(reports: list[dict]) -> list[dict]:
    """Return the latest saved analysis for each URL as one consolidated inventory."""
    targets = []
    seen_urls = set()
    for report in reports:  # Reports are newest-first.
        for index, scan in enumerate(report.get("scans", [])):
            url = scan.get("url")
            analysis = scan.get("analysis", {})
            if not url or url in seen_urls or not isinstance(analysis, dict):
                continue
            seen_urls.add(url)
            backfill_saved_server_identity(analysis)
            apply_server_dos_assessment(analysis)
            apply_request_desync_assessment(analysis)
            targets.append({
                "url": url, "analysis": analysis, "timestamp": report.get("timestamp"),
                "report_id": report.get("id"),
                # Legacy reports never had a lead ID. Derive a stable one so
                # they can still be placed in the deferred WordPress queue.
                "lead_id": scan.get("lead_id") or f"{report.get('id') or 'legacy'}-{index + 1}",
            })
    return targets


def latest_stored_urls(reports: list[dict]) -> set[str]:
    """Read inventory identities without recalculating any saved analysis."""
    return {
        scan["url"]
        for report in reports
        for scan in report.get("scans", [])
        if isinstance(scan, dict) and isinstance(scan.get("url"), str) and scan["url"]
    }


def stored_url_inventory() -> set[str]:
    """Read only URLs from SQLite so opening the class picker stays lightweight."""
    path = archive_database_path(SCAN_LOG_FILE)
    if archive_database_state(path) == "valid":
        try:
            connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
            try:
                rows = connection.execute(
                    """
                    SELECT DISTINCT json_extract(scan.value, '$.url')
                    FROM reports, json_each(reports.payload, '$.scans') AS scan
                    WHERE json_type(scan.value, '$.url') = 'text'
                    """
                ).fetchall()
            finally:
                connection.close()
            return {url for (url,) in rows if isinstance(url, str) and url}
        except sqlite3.Error:
            pass
    return latest_stored_urls(load_stored_reports())


def queued_target_urls() -> tuple[list[str], str | None]:
    """Return the durable scan queue without duplicating already-scanned URLs."""
    states = all_queue_states()
    urls = list(dict.fromkeys(
        url for state in states for url in (state.get("pending") or [])
    ))
    saved_at = max(
        (str(state.get("saved_at")) for state in states if state.get("saved_at")),
        default=None,
    )
    return urls, saved_at


def classified_targets(reports: list[dict], class_id: str) -> list[dict]:
    """Combine archived and queued websites for one user-created section."""
    state = load_target_classes()
    valid_ids = {item["id"] for item in state["classes"]}
    if class_id not in valid_ids:
        return []
    targets = latest_stored_targets(reports)
    scanned_urls = {target["url"] for target in targets}
    queued_urls, queued_at = queued_target_urls()
    targets.extend({
        "url": url,
        "analysis": {},
        "timestamp": queued_at,
        "report_id": None,
        "lead_id": None,
        "queue_status": "queued",
    } for url in queued_urls if url not in scanned_urls)
    return [target for target in targets if target_class_id(target["url"], state) == class_id]


def target_class_listing(reports: list[dict] | None = None) -> list[dict]:
    """Return cheap section counts without sending any scan analysis to the browser."""
    state = load_target_classes()
    scanned_urls = latest_stored_urls(reports) if reports is not None else stored_url_inventory()
    queued_urls, _ = queued_target_urls()
    queued_set = set(queued_urls)
    all_urls = scanned_urls | queued_set
    counts = {
        item["id"]: {"total": 0, "scanned": 0, "queued": 0}
        for item in state["classes"]
    }
    for url in all_urls:
        class_id = target_class_id(url, state)
        bucket = counts.get(class_id, counts[DEFAULT_TARGET_CLASS_ID])
        bucket["total"] += 1
        bucket["scanned"] += int(url in scanned_urls)
        bucket["queued"] += int(url in queued_set)
    return [{**item, **counts[item["id"]]} for item in state["classes"]]


def stored_target_matches(target: dict, args) -> bool:
    """Apply combined finding, manual-review, server, and protocol filters."""
    filters = {item for item in args.get("filter", "all").split(",") if item and item != "all"}
    manual_filter_statuses = {
        filter_name.removeprefix("manual_") for filter_name in filters if filter_name.startswith("manual_")
    }
    non_manual_filters = {filter_name for filter_name in filters if not filter_name.startswith("manual_")}
    analysis = target.get("analysis", {})
    plugin_by_slug = {
        plugin.get("slug"): plugin for plugin in (analysis.get("plugins_detected") or []) if plugin.get("slug")
    }
    applicable_exploits = sum(
        item.get("applicable_matches", item.get("exploits_found", 0)
                 if plugin_by_slug.get(slug, {}).get("vulnerable") else 0)
        for slug, item in (analysis.get("plugin_exploits") or {}).items()
    ) + sum(item.get("applicable_matches", 0) for item in (analysis.get("theme_exploits") or {}).values())
    searchsploit_name_matches = sum(
        item.get("name_matches", item.get("exploits_found", 0))
        for group in (analysis.get("plugin_exploits") or {}, analysis.get("theme_exploits") or {})
        for item in group.values()
    )
    searchsploit_version_matches = sum(
        item.get("version_query_matches", 0)
        for group in (analysis.get("plugin_exploits") or {}, analysis.get("theme_exploits") or {})
        for item in group.values()
    )
    protocols = set(analysis.get("communication_protocols") or [])
    if analysis.get("communication_protocol"):
        protocols.add(analysis["communication_protocol"])
    checks = {
        "high": analysis.get("risk_score", 0) >= 50,
        "unshielded": analysis.get("unshielded") is True,
        "no_cdn": analysis.get("cdn_detected") is False,
        "wordpress": analysis.get("wordpress_detected") is True,
        "wp_not_run": analysis.get("wordpress_checks_enabled") is False,
        "version": bool(analysis.get("wordpress_versions")),
        "monitored": bool(affected_wordpress_versions(analysis)),
        "xmlrpc": analysis.get("xmlrpc_accessible") is True,
        "plugin_alert": bool(analysis.get("plugins_detected") or analysis.get("themes_detected")),
        "plugin_version": any(plugin.get("version") for plugin in (analysis.get("plugins_detected") or [])),
        "component_version_missing": any(
            not item.get("version")
            for item in (analysis.get("plugins_detected") or []) + (analysis.get("themes_detected") or [])
        ),
        "theme": bool(analysis.get("themes_detected")),
        "searchsploit_match": applicable_exploits > 0,
        "searchsploit_name_match": searchsploit_name_matches > 0,
        "searchsploit_version_match": searchsploit_version_matches > 0,
        "version_missing": analysis.get("wordpress_detected") is True and not analysis.get("wordpress_versions"),
        "server": bool(analysis.get("server_banner") or analysis.get("server_name")),
        "server_version": bool(analysis.get("server_version")),
        "dos_affected": analysis.get("server_dos_affected_count", 0) > 0,
        "dos_review": analysis.get("server_dos_review_count", 0) > 0,
        "http2_bomb": any(
            item.get("key", "").startswith("http2-bomb") and item.get("status") == "affected"
            for item in analysis.get("server_dos_assessments") or []
        ),
        "desync_review": analysis.get("desync_review_count", 0) > 0,
        "desync_version_match": analysis.get("desync_version_match_count", 0) > 0,
        "cl0_review": any(
            item.get("key") in {"cl0", "client-side", "pause-based"} and item.get("status") == "review"
            for item in analysis.get("desync_assessments") or []
        ),
        "h2_desync_review": any(
            item.get("key") in {"h2-zero", "h2-cl"} and item.get("status") == "review"
            for item in analysis.get("desync_assessments") or []
        ),
        "proxy_chain": analysis.get("desync_surface", {}).get("front_end_chain_detected") is True,
        "protocol_http1": any(protocol.startswith("HTTP/1") for protocol in protocols),
        "protocol_http2": "HTTP/2" in protocols,
        "protocol_http3": "HTTP/3" in protocols,
        "tool_error": analysis.get("scan_usage", {}).get("tool_errors", 0) > 0
                      or analysis.get("searchsploit_usage", {}).get("errors", 0) > 0,
        "incomplete": analysis.get("scan_status") in {"partial", "unreachable"}
                      or (not analysis.get("scan_status") and analysis.get("scan_usage", {}).get("tool_errors", 0) >= 3),
    }
    server_query = str(args.get("server_query", "") or "").strip().lower()
    server_haystack = " ".join(str(analysis.get(field) or "") for field in (
        "server_banner", "server_name", "server_version",
    )).lower()
    manual_matches = not manual_filter_statuses or manual_review_status(analysis) in manual_filter_statuses
    return (
        manual_matches
        and all(checks.get(filter_name, False) for filter_name in non_manual_filters)
        and (not server_query or server_query in server_haystack)
    )


def stored_targets(reports: list[dict], args) -> list[dict]:
    """Return latest unique targets after applying all requested filters."""
    return [target for target in latest_stored_targets(reports) if stored_target_matches(target, args)]


def history_targets_for_args(reports: list[dict], args) -> list[dict]:
    """Apply an optional class before the existing archive filters."""
    class_id = str(args.get("class_id") or "").strip()
    targets = classified_targets(reports, class_id) if class_id else latest_stored_targets(reports)
    return [target for target in targets if stored_target_matches(target, args)]


def export_boolean(value) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "no"
    return "unknown"


def export_join(values) -> str:
    return "; ".join(str(value) for value in (values or []) if value not in (None, ""))


def export_protocol_compatibility(analysis: dict) -> str:
    items = []
    for item in analysis.get("protocol_compatibility") or []:
        detail = f"{item.get('protocol', 'unknown')}: {item.get('status', 'unknown')}"
        if item.get("negotiated"):
            detail += f" ({item['negotiated']})"
        if item.get("detail"):
            detail += f" - {item['detail']}"
        items.append(detail)
    return export_join(items) or "dedicated compatibility probes not stored"


def export_server_dos(analysis: dict) -> str:
    items = []
    for item in analysis.get("server_dos_assessments") or []:
        identity = item.get("name", "unknown")
        if item.get("cve"):
            identity += f" ({item['cve']})"
        detail = f"{identity}: {item.get('status', 'unknown')}"
        detail += f"; requires {item.get('requires_protocol', 'any protocol')}"
        if item.get("fixed_in"):
            detail += f"; {item['fixed_in']}"
        items.append(detail)
    return export_join(items)


def export_desync_advisories(analysis: dict) -> str:
    items = []
    for item in analysis.get("desync_version_advisories") or []:
        identity = export_join([item.get("name"), item.get("cve")])
        items.append(
            f"{identity}: {item.get('status', 'unknown')}; version {item.get('server_version') or 'unknown'}; "
            f"requires {item.get('requires_protocol', 'unknown protocol')}; setup not verified: "
            f"{item.get('unverified_setup') or item.get('setup', 'unknown')}"
        )
    return " | ".join(items)


def export_desync_variants(analysis: dict) -> str:
    items = []
    for item in analysis.get("desync_assessments") or []:
        evidence = ", ".join(
            f"[{requirement.get('status', 'unknown')}] {requirement.get('requirement', 'unknown')}: "
            f"{requirement.get('evidence', 'no evidence')}"
            for requirement in item.get("requirement_evidence") or []
        )
        items.append(
            f"{item.get('name', 'unknown')}: {item.get('status', 'unknown')}; "
            f"requires {item.get('requires_protocol', 'unknown protocol')}; {evidence}"
        )
    return " | ".join(items)


def export_desync_missing(analysis: dict) -> str:
    return " | ".join(
        f"{item.get('name', 'unknown')}: {export_join(item.get('unverified_requirements')) or 'none'}"
        for item in analysis.get("desync_assessments") or []
    )


def export_desync_conclusion(analysis: dict) -> str:
    version_matches = int(analysis.get("desync_version_match_count") or 0)
    reviews = int(analysis.get("desync_review_count") or 0)
    if analysis.get("desync_active_validation") is True:
        return "active validation recorded"
    if version_matches:
        return "server version advisory match; required setup unverified; exploit validation not performed"
    if reviews:
        return "safe prerequisites incomplete; configuration/staging review required; exploit validation not performed"
    return "required external protocols not compatible; exploit validation not performed"


HISTORY_EXPORT_COLUMNS = (
    "URL", "Saved at", "Report ID", "Lead ID", "WordPress check status",
    "Scan status", "Reachable", "Risk score", "Manual check",
    "Server banner", "Server product", "Server version", "Server evidence",
    "Primary communication protocol", "Observed protocols", "Protocol compatibility",
    "Proxy chain detected", "Proxy chain evidence", "Client connection reuse hint",
    "Back-end protocol", "Back-end connection reuse", "HTTP/2 to HTTP/1 downgrade",
    "Request body consumption", "Parser agreement",
    "CL.0/desync conclusion", "CL.0/desync version match count", "Desync version advisories",
    "Desync variant statuses and evidence", "Desync unverified requirements", "Desync active validation",
    "Server DoS affected count", "Server DoS review count", "Server DoS advisories",
    "WordPress detected", "WordPress versions", "Affected WordPress range",
    "Detected plugins", "Detected themes", "Vulnerable plugins/themes",
    "XML-RPC accessible", "WAF detected", "WAF providers", "CDN detected", "CDN providers",
    "Edge confidence", "HSTS enabled", "HTTP/3 compatible", "HTTP/3 advertised",
    "Missing security headers", "DNS records",
)


def history_export_row(target: dict) -> list:
    analysis = target.get("analysis") or {}
    surface = analysis.get("desync_surface") or {}
    server_evidence = export_join(
        f"{item.get('source', 'unknown')}: {item.get('value', '')}"
        for item in analysis.get("server_evidence") or []
    )
    components = lambda key: export_join(
        f"{item.get('name') or item.get('slug') or 'unknown'} {item.get('version') or 'version unknown'}"
        for item in analysis.get(key) or []
    )
    vulnerable_components = export_join(
        f"{item.get('name') or item.get('slug') or 'unknown'} {item.get('version') or 'version unknown'}"
        for item in (analysis.get("vulnerable_plugins") or []) +
                    (analysis.get("potentially_vulnerable_themes") or [])
    )
    return [
        target.get("url", ""), target.get("timestamp", ""), target.get("report_id", ""),
        target.get("lead_id", ""),
        analysis.get("wordpress_check_status")
        or ("not_run" if analysis.get("wordpress_checks_enabled") is False else "complete"),
        analysis.get("scan_status") or "legacy", export_boolean(analysis.get("reachable")),
        analysis.get("risk_score", ""), manual_review_status(analysis),
        analysis.get("server_banner") or "", analysis.get("server_name") or "",
        analysis.get("server_version") or "", server_evidence,
        analysis.get("communication_protocol") or "", export_join(analysis.get("communication_protocols")),
        export_protocol_compatibility(analysis),
        export_boolean(surface.get("front_end_chain_detected")), export_join(surface.get("front_end_evidence")),
        surface.get("client_connection_reuse") or "unknown", surface.get("backend_protocol") or "unknown",
        surface.get("backend_connection_reuse") or "unknown", surface.get("http2_to_http1_downgrade") or "unknown",
        surface.get("request_body_consumption") or "unknown", surface.get("parser_agreement") or "unknown",
        export_desync_conclusion(analysis), analysis.get("desync_version_match_count", 0),
        export_desync_advisories(analysis), export_desync_variants(analysis), export_desync_missing(analysis),
        "performed" if analysis.get("desync_active_validation") is True else "not performed",
        analysis.get("server_dos_affected_count", 0), analysis.get("server_dos_review_count", 0),
        export_server_dos(analysis), export_boolean(analysis.get("wordpress_detected")),
        export_join(analysis.get("wordpress_versions")),
        export_boolean(bool(affected_wordpress_versions(analysis))), components("plugins_detected"),
        components("themes_detected"), vulnerable_components, export_boolean(analysis.get("xmlrpc_accessible")),
        export_boolean(analysis.get("waf_detected")), export_join(analysis.get("waf_providers")),
        export_boolean(analysis.get("cdn_detected")), export_join(analysis.get("cdn_providers")),
        analysis.get("edge_confidence") or "unknown", export_boolean(analysis.get("hsts_enabled")),
        export_boolean(analysis.get("http3_compatible")), export_boolean(analysis.get("http3_advertised")),
        export_join(analysis.get("missing_security_headers")), export_join(analysis.get("dns_records")),
    ]


def csv_safe(value):
    """Prevent spreadsheet formula execution for remotely controlled text fields."""
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(("=", "+", "-", "@")) else text


def cached_scans_for(urls: list[str]) -> dict[str, dict]:
    cached = {}
    for report in load_stored_reports():
        for index, scan in enumerate(report.get("scans", [])):
            url = scan.get("url")
            analysis = scan.get("analysis")
            # A completed target is never silently re-tested. Older compact
            # analyses remain displayable through the frontend's defaults.
            if url in urls and url not in cached and isinstance(analysis, dict):
                backfill_saved_server_identity(analysis)
                apply_server_dos_assessment(analysis)
                apply_request_desync_assessment(analysis)
                cached[url] = {
                    "url": url, "lead_id": scan.get("lead_id") or f"{report.get('id') or 'legacy'}-{index + 1}",
                    "analysis": scan["analysis"], "results": {}, "cached": True,
                }
    return cached


def persist_cached_analysis(url: str, analysis: dict) -> None:
    with LOG_LOCK:
        reports = load_stored_reports()
        for report in reports:
            for scan in report.get("scans", []):
                if scan.get("url") == url:
                    scan["analysis"] = analysis
                    save_stored_reports(reports, changed_reports=[report])
                    return


def enrich_cached_component_versions(scan: dict) -> dict:
    """Upgrade an old cached report with component-only probes, never a full site rescan."""
    analysis = scan["analysis"]
    components = [
        ("plugin", item) for item in analysis.get("plugins_detected", [])
    ] + [("theme", item) for item in analysis.get("themes_detected", [])]
    if analysis.get("analysis_version", 0) >= ANALYSIS_VERSION or not components:
        return scan

    jobs = [
        (kind, item) for kind, item in components
        if not item.get("version") and valid_component_slug(item.get("slug", ""))
    ]
    selected = jobs[:MAX_COMPONENT_VERSION_LOOKUPS]
    started = time.monotonic()
    probe_results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=min(COMPONENT_VERSION_WORKERS, len(selected) or 1)) as executor:
        futures = {
            executor.submit(run_component_version_probe, kind, item["slug"], scan["url"]): (kind, item)
            for kind, item in selected
        }
        for future in as_completed(futures):
            kind, item = futures[future]
            try:
                probe = future.result()
            except Exception as exc:
                probe = {
                    "name": f"component_{kind}_{item['slug']}", "ok": False, "expected_miss": False,
                    "error": f"{type(exc).__name__}: {exc}", "output": "", "component_kind": kind,
                    "component_slug": item["slug"], "duration": 0,
                }
            probe_results[probe["name"]] = probe
            item["version_checked"] = True
            version = parse_component_probe_version(kind, probe.get("output", "")) if probe.get("ok") else None
            name = parse_component_probe_name(kind, probe.get("output", "")) if probe.get("ok") else None
            known = VULNERABLE_PLUGINS.get(item["slug"]) if kind == "plugin" else VULNERABLE_THEMES.get(item["slug"])
            if name and not known:
                item["name"] = name
                item["search_name"] = name
            if version:
                item.update({
                    "version": version, "source": "plugin readme" if kind == "plugin" else "theme stylesheet",
                    "version_evidence": "installed readme.txt" if kind == "plugin" else "installed style.css",
                })
                item.pop("version_lookup_error", None)
            else:
                item["version_lookup_error"] = (
                    "Conventional version file is not publicly accessible."
                    if probe.get("expected_miss") else probe.get("error") or "No reliable version header was found."
                )

    for plugin in analysis.get("plugins_detected", []):
        known = VULNERABLE_PLUGINS.get(plugin.get("slug"))
        if not known:
            plugin.setdefault("vulnerable", False)
            continue
        version = plugin.get("version")
        plugin.update({"name": known["name"], "search_name": known["name"],
                       "vulnerable_through": known["vulnerable_through"], "cves": known["cves"]})
        plugin["vulnerable"] = bool(version) and (
            (not known.get("affected_from") or version_key(version) >= version_key(known["affected_from"]))
            and version_key(version) <= version_key(known["vulnerable_through"])
        )
        plugin["matched_cves"] = known["cves"] if plugin["vulnerable"] else []
    for theme in analysis.get("themes_detected", []):
        known = VULNERABLE_THEMES.get(theme.get("slug"))
        theme["cves"] = known.get("cves", []) if known else []
        theme["potential"] = bool(known)

    plugins = analysis.get("plugins_detected", [])
    themes = analysis.get("themes_detected", [])
    exploit_search = search_exploits_for_plugins_and_themes(plugins, themes)
    apply_searchsploit_applicability(plugins, themes, exploit_search)
    analysis["vulnerable_plugins"] = [plugin for plugin in plugins if plugin.get("vulnerable")]
    analysis["potentially_vulnerable_themes"] = [theme for theme in themes if theme.get("potential")]
    analysis["plugin_exploits"] = exploit_search["plugins"]
    analysis["theme_exploits"] = exploit_search["themes"]
    analysis["searchsploit_usage"] = exploit_search["usage"]
    versioned = sum(bool(item.get("version")) for _, item in components)
    analysis["component_version_usage"] = {
        "detected": len(components), "versioned": versioned, "unknown": len(components) - versioned,
        "requested": len(jobs), "executed": len(selected), "skipped": len(jobs) - len(selected),
        "resolved_by_targeted_lookup": sum(
            bool(parse_component_probe_version(item["component_kind"], item.get("output", "")))
            for item in probe_results.values() if item.get("ok")
        ),
        "not_public": sum(item.get("expected_miss", False) for item in probe_results.values()),
        "errors": sum(not item.get("ok") and not item.get("expected_miss") for item in probe_results.values()),
        "workers": COMPONENT_VERSION_WORKERS, "global_limit": MAX_COMPONENT_VERSION_GLOBAL,
        "max_per_target": MAX_COMPONENT_VERSION_LOOKUPS, "duration": round(time.monotonic() - started, 2),
        "cached_enrichment": True,
    }
    matches = affected_wordpress_versions(analysis)
    analysis["target_version_matches"] = matches
    analysis["target_version_detected"] = bool(matches)
    analysis["analysis_version"] = ANALYSIS_VERSION
    scan["results"] = probe_results
    scan["component_enriched"] = True
    persist_cached_analysis(scan["url"], analysis)
    return scan


def probe_missing_component_versions(results: dict[str, dict], url: str) -> dict:
    """Run one bounded, targeted installed-file lookup for every unknown component."""
    started = time.monotonic()
    plugins, themes = find_wpscan_components(results)
    components = [("plugin", item) for item in plugins] + [("theme", item) for item in themes]
    jobs = []
    for kind, item in components:
        if item.get("version") or not valid_component_slug(item.get("slug", "")):
            continue
        existing_keys = [f"component_{kind}_{item['slug']}"]
        if kind == "plugin" and item["slug"] in VULNERABLE_PLUGINS:
            existing_keys.append(f"plugin_{item['slug']}")
        if any(key in results for key in existing_keys):
            continue
        jobs.append((kind, item["slug"]))

    selected = jobs[:MAX_COMPONENT_VERSION_LOOKUPS]
    probe_results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=min(COMPONENT_VERSION_WORKERS, len(selected) or 1)) as executor:
        futures = {
            executor.submit(run_component_version_probe, kind, slug, url): (kind, slug)
            for kind, slug in selected
        }
        for future in as_completed(futures):
            kind, slug = futures[future]
            key = f"component_{kind}_{slug}"
            try:
                probe_results[key] = future.result()
            except Exception as exc:
                probe_results[key] = {
                    "name": key, "display_name": f"cURL / {kind} version · {slug}", "command": key,
                    "ok": False, "exit_code": None, "error_type": "internal",
                    "error": f"{type(exc).__name__}: {exc}", "expected_miss": False,
                    "duration": 0, "output": f"Version lookup worker failed: {type(exc).__name__}: {exc}",
                    "component_kind": kind, "component_slug": slug,
                }
    results.update(probe_results)

    final_plugins, final_themes = find_wpscan_components(results)
    final_components = final_plugins + final_themes
    resolved = sum(bool(item.get("version")) for item in final_components)
    failures = [item for item in probe_results.values() if not item["ok"] and not item.get("expected_miss")]
    return {
        "detected": len(final_components), "versioned": resolved,
        "unknown": len(final_components) - resolved,
        "requested": len(jobs), "executed": len(selected), "skipped": len(jobs) - len(selected),
        "resolved_by_targeted_lookup": sum(
            bool(parse_component_probe_version(item["component_kind"], item.get("output", "")))
            for item in probe_results.values() if item.get("ok")
        ),
        "not_public": sum(item.get("expected_miss", False) for item in probe_results.values()),
        "errors": len(failures), "workers": COMPONENT_VERSION_WORKERS,
        "global_limit": MAX_COMPONENT_VERSION_GLOBAL, "max_per_target": MAX_COMPONENT_VERSION_LOOKUPS,
        "duration": round(time.monotonic() - started, 2),
    }


def is_wordpress_tool(name: str) -> bool:
    return name == "xmlrpc" or name.startswith("wordpress") or name.startswith("plugin_")


def scan_target(url: str, run_wordpress_checks: bool = True) -> dict:
    results: dict[str, dict] = {}
    started = time.monotonic()
    selected_tools = {
        name: command for name, command in TOOLS.items()
        if run_wordpress_checks or not is_wordpress_tool(name)
    }
    with SCAN_SEMAPHORE:
        with ThreadPoolExecutor(max_workers=min(TOOLS_PER_TARGET, len(selected_tools))) as executor:
            futures = {executor.submit(run_tool, name, url): name for name in selected_tools}
            for future in as_completed(futures):
                name = futures[future]
                try:
                    results[name] = future.result()
                except Exception as exc:
                    results[name] = {"name": name, "command": name, "ok": False, "exit_code": None,
                                     "error_type": "internal", "error": f"{type(exc).__name__}: {exc}",
                                     "duration": 0, "output": f"Tool worker failed: {type(exc).__name__}: {exc}"}
    ordered = {name: results[name] for name in selected_tools}
    component_version_usage = (
        probe_missing_component_versions(ordered, url) if run_wordpress_checks else {
            "detected": 0, "versioned": 0, "unknown": 0, "requested": 0,
            "executed": 0, "skipped": 0, "resolved_by_targeted_lookup": 0,
            "not_public": 0, "errors": 0, "workers": 0,
            "global_limit": MAX_COMPONENT_VERSION_GLOBAL,
            "max_per_target": MAX_COMPONENT_VERSION_LOOKUPS, "duration": 0,
            "disabled": True,
        }
    )
    analysis = analyze(ordered, url, run_wordpress_checks=run_wordpress_checks)
    analyzed_components = analysis["plugins_detected"] + analysis["themes_detected"]
    component_version_usage.update({
        "detected": len(analyzed_components),
        "versioned": sum(bool(item.get("version")) for item in analyzed_components),
        "unknown": sum(not item.get("version") for item in analyzed_components),
    })
    analysis["component_version_usage"] = component_version_usage
    operational_failures = [
        item for item in ordered.values() if not item["ok"] and not item.get("expected_miss")
    ]
    wordpress_failures = [
        item for item in operational_failures if is_wordpress_tool(item.get("name", ""))
    ]
    analysis["wordpress_check_status"] = (
        "not_run" if not run_wordpress_checks else "partial" if wordpress_failures else "complete"
    )
    expected_misses = [item for item in ordered.values() if item.get("expected_miss")]
    endpoint_misses = [item for item in expected_misses if item.get("name") not in PROTOCOL_PROBE_SPECS]
    protocol_compatibility = analysis.get("protocol_compatibility") or []
    analysis["scan_status"] = (
        "unreachable" if not analysis["reachable"] else "partial" if operational_failures else "complete"
    )
    analysis["scan_usage"] = {
        "tools_run": len(ordered), "base_tools": len(TOOLS),
        "tools_skipped": len(TOOLS) - len(ordered),
        "wordpress_checks_enabled": run_wordpress_checks,
        "tools_succeeded": sum(item["ok"] for item in ordered.values()),
        "tool_errors": len(operational_failures), "endpoint_misses": len(endpoint_misses),
        "protocol_probes": len(protocol_compatibility),
        "protocol_supported": sum(item.get("status") == "supported" for item in protocol_compatibility),
        "protocol_not_supported": sum(item.get("status") == "not_supported" for item in protocol_compatibility),
        "protocol_not_confirmed": sum(item.get("status") == "not_confirmed" for item in protocol_compatibility),
        "errors": [{"tool": item["name"], "type": item.get("error_type", "exit"),
                    "message": item.get("error") or "Tool did not complete."}
                   for item in operational_failures[:12]],
        "tool_workers": TOOLS_PER_TARGET, "max_active_targets": MAX_ACTIVE_TARGETS,
        "duration": round(time.monotonic() - started, 2),
    }
    return {
        "lead_id": uuid.uuid4().hex[:12],
        "url": url,
        "analysis": analysis,
        "results": ordered,
    }


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/history")
def history():
    return render_template("history.html")


@app.get("/docs/server-attack-compatibility.md")
def server_attack_compatibility_guide():
    return app.response_class(
        SECURITY_GUIDE_FILE.read_text(encoding="utf-8"),
        mimetype="text/markdown",
        headers={"Content-Disposition": 'inline; filename="server-attack-compatibility.md"'},
    )


@app.get("/api/history")
def get_history():
    reports = load_stored_reports()
    requested_class = str(request.args.get("class_id") or "").strip()
    class_state = load_target_classes()
    valid_class_ids = {item["id"] for item in class_state["classes"]}
    if requested_class and requested_class not in valid_class_ids:
        return jsonify({"error": "That class does not exist."}), 404
    all_targets = (classified_targets(reports, requested_class)
                   if requested_class else latest_stored_targets(reports))
    matching_targets = [
        target for target in all_targets if stored_target_matches(target, request.args)
    ]
    try:
        limit = max(1, min(int(request.args.get("limit", 50)), 200))
    except (TypeError, ValueError):
        limit = 50
    try:
        offset = max(0, int(request.args.get("offset", 0)))
    except (TypeError, ValueError):
        offset = 0
    page = matching_targets[offset:offset + limit]
    health_counts = {}
    for target in matching_targets:
        status = target.get("analysis", {}).get("scan_status") or "legacy"
        if target.get("queue_status") == "queued":
            status = "queued"
        health_counts[status] = health_counts.get(status, 0) + 1
        target["class_id"] = target_class_id(target["url"], class_state)
    report_metadata = [
        {key: report.get(key) for key in ("id", "timestamp", "summary", "invalid")}
        for report in filtered_reports(reports, request.args)
    ]
    return jsonify({
        # Batch metadata remains available without returning every target twice.
        "reports": report_metadata,
        "targets": page,
        "total": len(reports),
        "total_targets": len(all_targets),
        "filtered_total": len(matching_targets),
        "offset": offset,
        "limit": limit,
        "next_offset": offset + len(page),
        "has_more": offset + len(page) < len(matching_targets),
        "health_counts": health_counts,
        "storage": archive_storage_health(),
    })


@app.get("/api/classes")
def get_target_classes():
    """List sections and counts only; scan results remain unloaded."""
    return jsonify({"classes": target_class_listing()})


@app.post("/api/classes")
def create_target_class():
    payload = request.get_json(silent=True) or {}
    name = " ".join(str(payload.get("name") or "").strip().split())
    if not name or len(name) > 40:
        return jsonify({"error": "Class names must be between 1 and 40 characters."}), 400
    with TARGET_CLASSES_LOCK:
        state = load_target_classes()
        if any(item["name"].casefold() == name.casefold() for item in state["classes"]):
            return jsonify({"error": "A class with that name already exists."}), 409
        item = {"id": uuid.uuid4().hex[:12], "name": name}
        state["classes"].append(item)
        try:
            save_target_classes(state)
        except OSError as exc:
            return jsonify({"error": f"The class could not be saved: {exc}"}), 507
    return jsonify(item), 201


@app.patch("/api/classes/assignment")
def assign_target_class():
    payload = request.get_json(silent=True) or {}
    class_id = str(payload.get("class_id") or "").strip()
    try:
        url = normalize_url(str(payload.get("url") or ""))
    except (ValueError, UnicodeError) as exc:
        return jsonify({"error": str(exc)}), 400
    reports = load_stored_reports()
    known_urls = latest_stored_urls(reports)
    known_urls.update(queued_target_urls()[0])
    if url not in known_urls:
        return jsonify({"error": "That website is not currently scanned or queued."}), 404
    with TARGET_CLASSES_LOCK:
        state = load_target_classes()
        if class_id not in {item["id"] for item in state["classes"]}:
            return jsonify({"error": "That class does not exist."}), 404
        if class_id == DEFAULT_TARGET_CLASS_ID:
            state["assignments"].pop(url, None)
        else:
            state["assignments"][url] = class_id
        try:
            save_target_classes(state)
        except OSError as exc:
            return jsonify({"error": f"The class assignment could not be saved: {exc}"}), 507
    return jsonify({"url": url, "class_id": class_id})


@app.get("/api/storage")
def get_storage_health():
    health = archive_storage_health()
    try:
        backup_disk = disk_usage_for(backup_paths(SCAN_LOG_FILE)[0].parent)
        primary_disk = disk_usage_for(SCAN_LOG_FILE.parent)
        free = min(backup_disk.free, primary_disk.free)
        health.update({
            "free_bytes": free,
            "total_bytes": min(backup_disk.total, primary_disk.total),
            "backup_free_bytes": backup_disk.free,
            "primary_free_bytes": primary_disk.free,
            "minimum_reserve_bytes": MIN_STORAGE_RESERVE_BYTES,
            "writes_allowed": not health["recovery_required"]
                              and free >= MIN_STORAGE_RESERVE_BYTES,
        })
    except OSError as exc:
        health.update({"writes_allowed": False, "storage_error": str(exc)})
    return jsonify(health)


@app.get("/api/history/urls")
def export_history_urls():
    """Export every saved target matching the combined archive filters, one URL per line."""
    targets = history_targets_for_args(load_stored_reports(), request.args)
    body = "\n".join(target["url"] for target in targets)
    if body:
        body += "\n"
    filename = f"reconline-filtered-urls-{datetime.now().astimezone().date().isoformat()}.txt"
    return app.response_class(
        body, mimetype="text/plain",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Result-Count": str(len(targets)),
        },
    )


@app.get("/api/history/export.csv")
def export_history_csv():
    """Export every filtered saved target with assessment state and evidence."""
    targets = history_targets_for_args(load_stored_reports(), request.args)
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(HISTORY_EXPORT_COLUMNS)
    for target in targets:
        writer.writerow(csv_safe(value) for value in history_export_row(target))
    filename = f"reconline-filtered-details-{datetime.now().astimezone().date().isoformat()}.csv"
    return app.response_class(
        output.getvalue(), mimetype="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Result-Count": str(len(targets)),
        },
    )


@app.post("/api/history/validation")
def set_vulnerability_validation():
    payload = request.get_json(silent=True) or {}
    url = payload.get("url")
    status = payload.get("status")
    if status is None and isinstance(payload.get("validated"), bool):
        status = "vulnerable" if payload["validated"] else "unchecked"
    if not isinstance(url, str) or status not in MANUAL_REVIEW_STATUSES:
        return jsonify({"error": "A target URL and valid manual review status are required."}), 400

    with LOG_LOCK:
        reports = load_stored_reports()
        for report in reports:
            for scan in report.get("scans", []):
                if scan.get("url") == url and isinstance(scan.get("analysis"), dict):
                    scan["analysis"]["manual_review_status"] = status
                    scan["analysis"]["vulnerability_validated"] = status == "vulnerable"
                    try:
                        save_stored_reports(reports, changed_reports=[report])
                    except (ArchiveRecoveryRequired, OSError) as exc:
                        return jsonify({"error": str(exc)}), 507
                    return jsonify({"url": url, "status": status, "validated": status == "vulnerable"})
    return jsonify({"error": "No saved result exists for that target."}), 404


@app.get("/api/queue")
def get_queue_state():
    session_id = str(request.args.get("session_id") or "").strip() or None
    if session_id and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", session_id):
        return jsonify({"error": "The scan session identifier is invalid."}), 400
    with QUEUE_LOCK:
        return jsonify({**load_queue_state(session_id), "session_id": session_id})


@app.get("/api/queue/sessions")
def get_queue_sessions():
    """List resumable scan sessions without returning their target URLs."""
    with QUEUE_LOCK:
        store = load_queue_store()
    sessions = [{
        "id": session_id,
        "count": len(state.get("pending") or []),
        "paused": state.get("paused", True),
        "saved_at": state.get("saved_at") or state.get("client_saved_at"),
        "legacy": session_id == "legacy",
    } for session_id, state in store["sessions"].items()]
    sessions.sort(key=lambda item: str(item.get("saved_at") or ""), reverse=True)
    return jsonify({"sessions": sessions})


@app.post("/api/queue")
def set_queue_state():
    payload = request.get_json(silent=True) or {}
    session_id = str(payload.get("session_id") or "").strip() or None
    if session_id and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", session_id):
        return jsonify({"error": "The scan session identifier is invalid."}), 400
    pending = payload.get("pending", [])
    if not isinstance(pending, list):
        return jsonify({"error": "The saved queue targets must be supplied as a list."}), 400
    normalized = []
    seen = set()
    try:
        for target in pending:
            url = normalize_url(str(target))
            if url not in seen:
                normalized.append(url)
                seen.add(url)
    except (ValueError, UnicodeError) as exc:
        return jsonify({"error": f"The saved queue contains an invalid target: {exc}"}), 400
    authorized = payload.get("authorized") is True
    if normalized and not authorized:
        return jsonify({"error": "Authorization must remain confirmed for a non-empty saved queue."}), 400
    try:
        concurrency = max(1, min(MAX_ACTIVE_TARGETS, int(payload.get("concurrency", 6))))
    except (TypeError, ValueError):
        concurrency = 6
    force_rescan_urls = []
    if payload.get("run_wordpress_checks") is True:
        force_requested = payload.get("force_rescan_urls", [])
        if not isinstance(force_requested, list):
            return jsonify({"error": "Forced rescan targets must be supplied as a list."}), 400
        normalized_set = set(normalized)
        for value in force_requested:
            try:
                force_url = normalize_url(str(value))
            except (ValueError, UnicodeError) as exc:
                return jsonify({"error": f"The forced rescan list contains an invalid target: {exc}"}), 400
            if force_url in normalized_set and force_url not in force_rescan_urls:
                force_rescan_urls.append(force_url)
    client_saved_at = payload.get("saved_at") if isinstance(payload.get("saved_at"), str) else None
    state = {
        "version": 1, "pending": normalized, "paused": bool(payload.get("paused", True)),
        "concurrency": concurrency, "authorized": authorized,
        "run_wordpress_checks": payload.get("run_wordpress_checks") is True,
        "force_rescan_urls": force_rescan_urls,
        "client_saved_at": client_saved_at,
        "saved_at": datetime.now().astimezone().isoformat(),
    }
    with QUEUE_LOCK:
        store = load_queue_store()
        if session_id is None and any(key != "legacy" for key in store["sessions"]):
            return jsonify({
                "error": "A session_id is required when class-scoped queues exist; the queue was not changed."
            }), 400
        current = load_queue_state(session_id)
        try:
            current_time = datetime.fromisoformat(str(current.get("client_saved_at") or ""))
            incoming_time = datetime.fromisoformat(str(client_saved_at or ""))
            if current_time > incoming_time:
                return jsonify(current)
        except (TypeError, ValueError):
            pass
        try:
            save_queue_state(state, session_id)
        except OSError as exc:
            return jsonify({"error": f"The queue could not be saved safely: {exc}"}), 507
    class_state = load_target_classes()
    if normalized and session_id in {item["id"] for item in class_state["classes"]}:
        with TARGET_CLASSES_LOCK:
            class_state = load_target_classes()
            for url in normalized:
                if session_id == DEFAULT_TARGET_CLASS_ID:
                    class_state["assignments"].pop(url, None)
                else:
                    class_state["assignments"][url] = session_id
            try:
                save_target_classes(class_state)
            except OSError as exc:
                return jsonify({"error": f"The queue was saved, but its class assignment failed: {exc}"}), 507
    return jsonify({**state, "session_id": session_id})


@app.get("/api/wordpress-queue")
def get_wordpress_queue():
    with WORDPRESS_QUEUE_LOCK:
        state = load_wordpress_queue_state()
    return jsonify({**state, "count": len(state["pending"])})


@app.post("/api/wordpress-queue")
def add_to_wordpress_queue():
    """Add saved fast-scan leads to the durable WordPress deep-check queue."""
    payload = request.get_json(silent=True) or {}
    lead_ids = payload.get("lead_ids", [])
    if not isinstance(lead_ids, list):
        return jsonify({"error": "Lead IDs must be supplied as a list."}), 400

    requested = []
    requested_ids = set()
    for value in lead_ids:
        lead_id = str(value).strip()
        if lead_id and lead_id not in requested_ids:
            requested.append(lead_id)
            requested_ids.add(lead_id)
    available = {
        target["lead_id"]: target for target in latest_stored_targets(load_stored_reports())
    }

    with WORDPRESS_QUEUE_LOCK:
        state = load_wordpress_queue_state()
        queued_ids = {item["lead_id"] for item in state["pending"]}
        added, skipped = [], []
        for lead_id in requested:
            target = available.get(lead_id)
            if target is None:
                skipped.append({"lead_id": lead_id, "reason": "lead not found"})
                continue
            if target["analysis"].get("wordpress_checks_enabled") is not False:
                skipped.append({"lead_id": lead_id, "reason": "WordPress check already ran"})
                continue
            if lead_id in queued_ids:
                skipped.append({"lead_id": lead_id, "reason": "already queued"})
                continue
            state["pending"].append({"lead_id": lead_id, "url": target["url"]})
            queued_ids.add(lead_id)
            added.append(lead_id)
        try:
            save_wordpress_queue_state(state)
        except OSError as exc:
            return jsonify({"error": f"The WordPress queue could not be saved safely: {exc}"}), 507
    return jsonify({"added": added, "skipped": skipped, "pending": state["pending"],
                    "count": len(state["pending"])})


@app.post("/api/wordpress-queue/run-next")
def run_next_wordpress_lead():
    """Run one queued lead, preserving its identifier and prior archive history."""
    payload = request.get_json(silent=True) or {}
    if payload.get("authorized") is not True:
        return jsonify({"error": "Confirm that you are authorized to scan this target."}), 400
    health = archive_storage_health()
    if health["recovery_required"]:
        return jsonify({"error": "The saved archive needs recovery before queued checks can run."}), 503

    # Serializing this operation prevents two browser tabs from claiming the
    # same lead. The item stays durable until its upgraded report is committed.
    with WORDPRESS_QUEUE_LOCK:
        state = load_wordpress_queue_state()
        if not state["pending"]:
            return jsonify({"empty": True, "count": 0})
        item = state["pending"][0]
        try:
            upgraded = scan_target(item["url"], run_wordpress_checks=True)
            upgraded["lead_id"] = item["lead_id"]
            analysis = upgraded["analysis"]
            scored = analysis.get("reachable") is not False
            summary = {
                "targets": 1,
                "unshielded": int(analysis.get("unshielded") is True),
                "monitored_wordpress": int(bool(affected_wordpress_versions(analysis))),
                "wordpress": int(analysis.get("wordpress_detected") is True),
                "vulnerable_plugins": len(analysis.get("vulnerable_plugins") or []),
                "cve_matches": len([
                    plugin for plugin in (analysis.get("vulnerable_plugins") or [])
                    if plugin.get("matched_cves", plugin.get("cves", []))
                ]) + len(analysis.get("potentially_vulnerable_themes") or []),
                "xmlrpc_accessible": int(analysis.get("xmlrpc_accessible") is True),
                "scored_targets": int(scored),
                "average_risk": analysis.get("risk_score", 0) if scored else 0,
            }
            stored_report = store_scan_report([upgraded], summary, [])
            state["pending"] = [
                pending for pending in state["pending"]
                if pending["lead_id"] != item["lead_id"]
            ]
            save_wordpress_queue_state(state)
        except (ArchiveRecoveryRequired, OSError) as exc:
            return jsonify({
                "error": f"The queued check was not committed; the lead remains queued: {exc}",
                "lead_id": item["lead_id"], "count": len(state["pending"]),
            }), 507
        except Exception as exc:
            return jsonify({
                "error": f"The queued WordPress check failed; the lead remains queued: {type(exc).__name__}: {exc}",
                "lead_id": item["lead_id"], "count": len(state["pending"]),
            }), 500
    return jsonify({
        "empty": False, "lead_id": item["lead_id"], "url": item["url"],
        "scan": upgraded, "stored_report": {
            "id": stored_report["id"], "timestamp": stored_report["timestamp"],
        }, "count": len(state["pending"]),
    })


@app.post("/api/scan")
def scan():
    payload = request.get_json(silent=True) or {}
    if payload.get("authorized") is not True:
        return jsonify({"error": "Confirm that you are authorized to scan this target."}), 400
    raw_urls = payload.get("urls")
    if raw_urls is None:
        raw_urls = [payload.get("url", "")]
    if not isinstance(raw_urls, list):
        return jsonify({"error": "The targets must be supplied as a list."}), 400
    # Existing API clients retain the historical full-scan behavior. The web UI
    # always sends an explicit boolean and defaults it to the faster mode.
    run_wordpress_checks = payload.get("run_wordpress_checks", True) is True
    force_rescan = payload.get("force_rescan") is True
    if force_rescan and not run_wordpress_checks:
        return jsonify({"error": "Forced rescans require WordPress deep checks to remain enabled."}), 400

    storage_health = archive_storage_health()
    if storage_health["recovery_required"]:
        return jsonify({
            "error": "The saved archive needs recovery. New scans are blocked so previous client data is not overwritten.",
            "storage": storage_health,
        }), 503
    try:
        existing_size = SCAN_LOG_FILE.stat().st_size if SCAN_LOG_FILE.exists() else 0
        ensure_storage_reserve(backup_paths(SCAN_LOG_FILE)[0].parent, existing_size)
        ensure_storage_reserve(SCAN_LOG_FILE.parent, existing_size)
    except OSError as exc:
        return jsonify({"error": f"The scan was not started because results cannot be stored safely: {exc}"}), 507

    normalized = []
    seen = set()
    errors = []
    for index, value in enumerate(raw_urls):
        try:
            url = normalize_url(str(value))
            if url not in seen:
                normalized.append(url)
                seen.add(url)
        except (ValueError, UnicodeError) as exc:
            errors.append({"target": str(value), "error": str(exc), "line": index + 1})

    if not normalized:
        return jsonify({"error": "No valid website URLs were supplied.", "invalid": errors}), 400
    previous_targets = {
        target["url"]: target for target in latest_stored_targets(load_stored_reports())
    } if force_rescan else {}
    cached_scans = {} if force_rescan else cached_scans_for(normalized)
    cached_to_enrich = {
        url: cached for url, cached in cached_scans.items()
        if cached["analysis"].get("analysis_version", 0) < ANALYSIS_VERSION
        and (cached["analysis"].get("plugins_detected") or cached["analysis"].get("themes_detected"))
    }
    if run_wordpress_checks and cached_to_enrich:
        with ThreadPoolExecutor(max_workers=min(TARGET_WORKERS, len(cached_to_enrich))) as executor:
            future_map = {
                executor.submit(enrich_cached_component_versions, cached): url
                for url, cached in cached_to_enrich.items()
            }
            for future in as_completed(future_map):
                url = future_map[future]
                try:
                    cached_scans[url] = future.result()
                except Exception as exc:
                    cached_scans[url]["analysis"]["component_version_usage"] = {
                        "error": f"Cached component enrichment failed: {type(exc).__name__}: {exc}",
                        "detected": len(cached_scans[url]["analysis"].get("plugins_detected", []))
                                    + len(cached_scans[url]["analysis"].get("themes_detected", [])),
                    }
    uncached_urls = [url for url in normalized if url not in cached_scans]
    fresh_scans = []
    if uncached_urls:
        with ThreadPoolExecutor(max_workers=min(TARGET_WORKERS, len(uncached_urls))) as executor:
            future_map = {
                executor.submit(scan_target, url, run_wordpress_checks): url for url in uncached_urls
            }
            for future in as_completed(future_map):
                url = future_map[future]
                try:
                    completed = future.result()
                    previous = previous_targets.get(url)
                    if previous:
                        completed["lead_id"] = previous["lead_id"]
                        previous_analysis = previous.get("analysis") or {}
                        for field in ("manual_review_status", "vulnerability_validated"):
                            if field in previous_analysis:
                                completed["analysis"][field] = previous_analysis[field]
                    fresh_scans.append(completed)
                except Exception as exc:
                    errors.append({"target": url, "error": f"Scan worker failed: {type(exc).__name__}: {exc}"})
    available = {scan["url"]: scan for scan in fresh_scans}
    scans = [cached_scans.get(url) or available.get(url) for url in normalized]
    scans = [scan for scan in scans if scan is not None]
    if not scans:
        return jsonify({"error": "No targets completed successfully.", "invalid": errors}), 500

    scored_scans = [scan for scan in scans if scan["analysis"].get("reachable") is not False]
    summary = {
        "targets": len(scans),
        "unshielded": sum(scan["analysis"]["unshielded"] for scan in scans),
        "monitored_wordpress": sum(bool(affected_wordpress_versions(scan["analysis"])) for scan in scans),
        "wordpress": sum(scan["analysis"]["wordpress_detected"] for scan in scans),
        "vulnerable_plugins": sum(len(scan["analysis"]["vulnerable_plugins"]) for scan in scans),
        "cve_matches": sum(
            len([plugin for plugin in scan["analysis"]["vulnerable_plugins"]
                 if plugin.get("matched_cves", plugin.get("cves", []))])
            + len(scan["analysis"]["potentially_vulnerable_themes"])
            for scan in scans
        ),
        "xmlrpc_accessible": sum(scan["analysis"]["xmlrpc_accessible"] for scan in scans),
        "scored_targets": len(scored_scans),
        "average_risk": (round(sum(scan["analysis"]["risk_score"] for scan in scored_scans) / len(scored_scans))
                         if scored_scans else 0),
    }
    try:
        stored_report = store_scan_report(scans, summary, errors) if fresh_scans else None
    except (ArchiveRecoveryRequired, OSError) as exc:
        return jsonify({
            "error": f"The scan completed but was not committed, so the target remains queued: {exc}",
            "scans": scans, "summary": summary, "invalid": errors,
            "storage": archive_storage_health(),
        }), 507
    response = {
        "scans": scans, "summary": summary, "invalid": errors,
        "stored_report": {"id": stored_report["id"], "timestamp": stored_report["timestamp"]} if stored_report else None,
        "reused_targets": len(cached_scans),
        "wordpress_checks_enabled": run_wordpress_checks,
        "force_rescan": force_rescan,
    }
    if len(scans) == 1:
        response.update(scans[0])
    return jsonify(response)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.getenv("PORT", "5050")), debug=False)
