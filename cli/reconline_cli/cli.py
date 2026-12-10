"""Standalone single-target and batch feature scanner."""
from __future__ import annotations

import argparse
import csv
import json
import queue
import shutil
import signal
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from threading import current_thread, main_thread

from . import __version__, engine, processes
from .reporting import clean, text_report


def parser():
    result = argparse.ArgumentParser(
        description='Reconline: website feature and exposure checks without a web server.',
        epilog='Use only on sites you own or are authorized to assess. Full checks are the default.',
    )
    result.add_argument('sites', nargs='*', help='URLs or hostnames (HTTPS assumed)')
    result.add_argument('-f', '--file', action='append', default=[], metavar='FILE', help='one site per line; repeatable; - reads stdin')
    result.add_argument('-j', '--jobs', type=int, default=2, metavar='N', help='concurrent sites, 1–8 (default: 2)')
    result.add_argument('--fast', action='store_true', help='skip WordPress deep/component checks; keep general feature checks')
    result.add_argument('--format', choices=('text', 'json', 'jsonl', 'csv'), default='text', help='result format (default: text)')
    result.add_argument('-o', '--output', type=Path, help='write results to this file instead of stdout')
    result.add_argument('-q', '--quiet', action='store_true', help='hide progress and diagnostic messages on stderr')
    result.add_argument('-v', '--verbose', action='store_true', help='include raw evidence and prerequisite details in text reports')
    result.add_argument('--doctor', action='store_true', help='check local tool availability, without scanning')
    result.add_argument('--version', action='version', version=f'Reconline CLI {__version__}')
    return result


def load_targets(sites, files, stdin):
    candidates = [(site, 'argument') for site in sites]
    for filename in files:
        if filename == '-':
            lines = stdin.read().splitlines()
        else:
            lines = Path(filename).read_text(encoding='utf-8-sig').splitlines()
        candidates.extend((line.strip(), f'{filename}:{number}') for number, line in enumerate(lines, 1)
                          if line.strip() and not line.lstrip().startswith('#'))
    targets, invalid, seen = [], [], set()
    for value, source in candidates:
        try:
            if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
                raise ValueError('Whitespace/control characters are not allowed in a target; use one URL per line.')
            url = engine.normalize_url(value)
            if url not in seen:
                targets.append(url)
                seen.add(url)
        except (ValueError, UnicodeError) as exc:
            invalid.append({'target': value, 'source': source, 'error': str(exc)})
    return targets, invalid


def doctor(fast, stream):
    binaries = [('curl', 'curl'), ('ProjectDiscovery httpx', engine.PROJECTDISCOVERY_HTTPX),
                ('wafw00f', 'wafw00f'), ('whatweb', 'whatweb'), ('dig', 'dig')]
    if not fast:
        binaries += [('WPProbe', engine.WPPROBE), ('searchsploit', 'searchsploit')]
    missing = False
    for label, binary in binaries:
        path = shutil.which(binary)
        print(f"{label}: {clean(path) if path else 'MISSING (' + clean(binary) + ')'}", file=stream)
        missing |= path is None
    print('HTTP/2 and HTTP/3 also require support in your curl build; inspect curl --version.', file=stream)
    print('WPProbe needs its local vulnerability database; Searchsploit needs its local exploit database.', file=stream)
    return int(missing)


class Progress:
    def __init__(self, total, quiet, stream):
        self.total, self.quiet, self.stream = total, quiet, stream
        self.completed = 0
        self.states = {}
        self.last = time.monotonic()

    def message(self, message):
        if not self.quiet:
            print(clean(message), file=self.stream, flush=True)

    def event(self, url, stage, details):
        self.states[url] = stage
        prefix = f'[{self.completed}/{self.total} sites] {url}'
        if stage == 'check':
            state = 'ok' if details['ok'] else 'not confirmed / not public' if details['expected_miss'] else 'error'
            self.message(f"{prefix} | checks {details['completed']}/{details['total']}: {details['name']} ({state})")
        elif stage != 'finished':
            self.message(f'{prefix} | {stage}')
        self.last = time.monotonic()

    def done(self, scan):
        self.completed += 1
        self.states.pop(scan['url'], None)
        self.message(f"[{self.completed}/{self.total} sites] {scan['url']} | {scan.get('analysis', {}).get('scan_status', 'error')}")

    def heartbeat(self):
        if self.states and time.monotonic() - self.last >= 5:
            active = '; '.join(f'{url}: {stage}' for url, stage in self.states.items())
            self.message(f'[{self.completed}/{self.total} sites] working | {active}')
            self.last = time.monotonic()


def timestamp():
    return datetime.now(timezone.utc).isoformat()


class Writer:
    def __init__(self, stream, fmt, verbose):
        self.stream, self.fmt, self.verbose = stream, fmt, verbose
        self.csv = csv.writer(stream) if fmt == 'csv' else None
        if self.csv:
            self.csv.writerow((*engine.HISTORY_EXPORT_COLUMNS, 'CLI error'))

    def scan(self, scan):
        if self.fmt == 'text':
            self.stream.write(text_report(scan, self.verbose))
        elif self.fmt == 'jsonl':
            self.stream.write(json.dumps(scan, ensure_ascii=True) + '\n')
        elif self.csv:
            row = engine.history_export_row(scan)
            errors = '; '.join([scan['error']] if scan.get('error') else scan.get('cli_errors') or [])
            self.csv.writerow([engine.csv_safe(value) for value in (*row, errors)])
        self.stream.flush()

    def finish(self, payload):
        if self.fmt == 'json':
            json.dump(payload, self.stream, indent=2, ensure_ascii=True)
            self.stream.write('\n')
        elif self.fmt == 'text':
            summary = payload['summary']
            self.stream.write(f"\nFinished: {summary['completed']}/{summary['targets']} sites; "
                              f"{summary['complete']} complete, {summary['partial']} partial, "
                              f"{summary['unreachable']} unreachable, {summary['errors']} worker errors; "
                              f"{summary['invalid']} invalid; {summary['duration']}s\n")
            if payload['interrupted']:
                self.stream.write(f"Interrupted; {len(payload['pending'])} sites unfinished. Completed results retained.\n")
        self.stream.flush()


def run_batch(targets, invalid, args, writer, stderr):
    stop = [False]
    previous_handler = None
    if current_thread() is main_thread():
        # Handle signals between work units, including Python loop back-edges,
        # so an asynchronous exception cannot bypass resource cleanup.
        def request_stop(_signum, _frame):
            stop[0] = True
        previous_handler = signal.signal(signal.SIGINT, request_stop)
    try:
        return _run_batch(targets, invalid, args, writer, stderr, stop)
    finally:
        if previous_handler is not None:
            signal.signal(signal.SIGINT, previous_handler)


def _run_batch(targets, invalid, args, writer, stderr, stop):
    started = time.monotonic()
    events = queue.Queue()
    progress = Progress(len(targets), args.quiet, stderr)
    scans = {}
    iterator = iter(targets)
    pool = ThreadPoolExecutor(max_workers=args.jobs)
    futures = {}
    processes.reset()

    def submit():
        url = next(iterator, None)
        if url is not None:
            def notify(stage, **details):
                events.put((url, stage, details))
            futures[pool.submit(engine.scan_target, url, not args.fast, progress=notify)] = url

    def drain_events():
        while True:
            try:
                progress.event(*events.get_nowait())
            except queue.Empty:
                break

    def collect(future, url):
        try:
            scan = future.result()
        except Exception as exc:
            scan = {'url': url, 'error': f'{type(exc).__name__}: {exc}', 'analysis': {'scan_status': 'error'}, 'results': {}}
        # The web engine's base-tool status excludes follow-up lookup failures.
        # CLI completion/exit status must account for those checks as well.
        analysis = scan.get('analysis') or {}
        issues = []
        for key, label in (('component_version_usage', 'Component version lookup'),
                           ('searchsploit_usage', 'Searchsploit')):
            errors = (analysis.get(key) or {}).get('errors', 0)
            if errors:
                issues.append(f'{label}: {errors} errors')
        version_check = analysis.get('wordpress_version_check') or {}
        if version_check.get('used') and version_check.get('summary', '').startswith(('Checker unavailable:', 'Target unreachable:')):
            issues.append('Direct-origin checker: ' + version_check['summary'])
        if issues:
            scan['cli_errors'] = issues
            if analysis.get('scan_status') == 'complete':
                analysis['scan_status'] = 'partial'
            if analysis.get('wordpress_check_status') == 'complete':
                analysis['wordpress_check_status'] = 'partial'
        scan['timestamp'] = timestamp()
        writer.scan(scan)
        # Streaming formats need only completion metadata in memory.
        scans[url] = scan if args.format == 'json' else {
            'url': url, 'analysis': {'scan_status': analysis.get('scan_status', 'error')},
        }
        progress.done(scan)

    try:
        for _ in range(min(args.jobs, len(targets))):
            submit()
        while futures and not stop[0]:
            done, _ = wait(futures, timeout=0.2, return_when=FIRST_COMPLETED)
            if stop[0]:
                break
            drain_events()
            for future in done:
                collect(future, futures.pop(future))
                if not stop[0]:
                    submit()
            progress.heartbeat()
    except KeyboardInterrupt:
        stop[0] = True
    finally:
        if stop[0]:
            processes.cancel()
            progress.message('Interrupted. Stopping running tools and retaining completed results...')
            # Retain results already completed at the time of interruption.
            for future, url in tuple(futures.items()):
                if future.done() and not future.cancelled():
                    try:
                        future.result()
                    except Exception:
                        continue
                    collect(future, url)
        processes.cancel()
        for future in futures:
            future.cancel()
        pool.shutdown(wait=True, cancel_futures=True)
    statuses = [scan.get('analysis', {}).get('scan_status') for scan in scans.values()]
    payload = {
        'version': __version__, 'timestamp': timestamp(), 'wordpress_checks_enabled': not args.fast,
        'interrupted': stop[0], 'invalid': invalid,
        'pending': [url for url in targets if url not in scans],
        'summary': {'targets': len(targets), 'completed': len(scans), 'complete': statuses.count('complete'),
                    'partial': statuses.count('partial'), 'unreachable': statuses.count('unreachable'),
                    'errors': statuses.count('error'), 'invalid': len(invalid),
                    'duration': round(time.monotonic() - started, 2)},
        'scans': [scans[url] for url in targets if url in scans],
    }
    writer.finish(payload)
    return 130 if stop[0] else int(bool(invalid) or any(status != 'complete' for status in statuses))


def main(argv=None):
    argument_parser = parser()
    args = argument_parser.parse_args(argv)
    if not 1 <= args.jobs <= engine.MAX_ACTIVE_TARGETS:
        argument_parser.error('--jobs must be between 1 and 8')
    if args.doctor:
        return doctor(args.fast, sys.stdout)
    try:
        targets, invalid = load_targets(args.sites, args.file, sys.stdin)
    except (OSError, UnicodeError) as exc:
        argument_parser.error(f'Cannot read target list: {exc}')
    if not targets and not invalid:
        argument_parser.error('Supply a site or --file FILE (use --file - for stdin).')
    for item in invalid:
        if not args.quiet:
            print(f"Invalid target ({clean(item['source'])}): {clean(item['target'])}: {clean(item['error'])}", file=sys.stderr)
    stream = None
    try:
        stream = args.output.open('w', encoding='utf-8', newline='') if args.output else sys.stdout
        writer = Writer(stream, args.format, args.verbose)
        return run_batch(targets, invalid, args, writer, sys.stderr)
    except BrokenPipeError:
        # Avoid a second BrokenPipe during Python's final stdout flush.
        if not args.output:
            sys.stdout = open('/dev/null' if sys.platform != 'win32' else 'nul', 'w')
        return 1
    except OSError as exc:
        print(f'Cannot write report: {clean(exc)}', file=sys.stderr)
        return 2
    finally:
        if args.output and stream is not None:
            try:
                stream.close()
            except OSError:
                # A write/flush failure has already been reported above.
                pass
