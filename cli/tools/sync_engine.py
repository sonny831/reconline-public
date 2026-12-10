#!/usr/bin/env python3
"""Refresh the portable scan engine from the web app; never needed at runtime."""
from __future__ import annotations

import argparse
import ast
from pathlib import Path


def snapshot(source: str) -> str:
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    chunks = []
    copying = False
    starts = {'ANALYSIS_VERSION', 'export_boolean', 'probe_missing_component_versions'}
    stops = {'ArchiveRecoveryRequired', 'cached_scans_for', 'index'}
    found = set()
    for node in tree.body:
        name = getattr(node, 'name', None)
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
        if name in starts:
            found.add(name)
            copying = True
        if name in stops:
            found.add(name)
            copying = False
        if copying:
            chunks.append(''.join(lines[node.lineno - 1:node.end_lineno]))
    if found != starts | stops:
        raise ValueError('The web scan engine structure changed; review snapshot boundaries.')
    body = '\n\n'.join(chunks)
    body = body.replace(
        'def scan_target(url: str, run_wordpress_checks: bool = True) -> dict:',
        'def scan_target(url: str, run_wordpress_checks: bool = True, *, progress=None) -> dict:'
        '\n    def emit(stage, **details):'
        '\n        subprocess.check_cancelled()'
        '\n        if progress is not None:'
        '\n            progress(stage, **details)'
        '\n    emit("started")',
    )
    body = body.replace(
        '    ordered = {name: results[name] for name in selected_tools}',
        '                emit("check", name=name, completed=len(results), total=len(selected_tools),'
        '\n                     ok=results[name]["ok"], expected_miss=results[name].get("expected_miss", False))'
        '\n    if run_wordpress_checks:'
        '\n        emit("components")'
        '\n    ordered = {name: results[name] for name in selected_tools}',
    )
    body = body.replace(
        '    analysis = analyze(ordered, url, run_wordpress_checks=run_wordpress_checks)',
        '    emit("analysis")'
        '\n    analysis = analyze(ordered, url, run_wordpress_checks=run_wordpress_checks)'
        '\n    emit("finished")',
    )
    return '''# Generated from app.py by tools/sync_engine.py. Edit checks in app.py and resync.
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit, urlunsplit

from . import processes as subprocess
from .version_check import check_url as check_wordpress_url

''' + body.rstrip() + '\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    cli = Path(__file__).resolve().parents[1]
    source = cli.parent / 'app.py'
    text = source.read_text(encoding='utf-8')
    snapshots = {cli / 'reconline_cli' / 'engine.py': snapshot(text)}
    for name in ('__init__.py', 'checker.py', 'http_client.py', 'version_detector.py'):
        content = (cli.parent / 'version_check' / name).read_text(encoding='utf-8')
        if name == 'http_client.py':
            content = content.replace('class TargetError(Exception):',
                                      'from ..processes import check_cancelled\n\n\nclass TargetError(Exception):')
            content = content.replace('        start = time.monotonic()',
                                      '        check_cancelled()\n        start = time.monotonic()')
        snapshots[cli / 'reconline_cli' / 'version_check' / name] = content
    for target, result in snapshots.items():
        if args.check:
            if target.read_text(encoding='utf-8') != result:
                parser.exit(1, 'Portable engine differs: run python3 cli/tools/sync_engine.py\n')
        else:
            target.write_text(result, encoding='utf-8')


if __name__ == '__main__':
    main()
