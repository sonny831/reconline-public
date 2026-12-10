from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest.mock import patch

CLI = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(CLI))

from reconline_cli import engine, processes
from reconline_cli.cli import load_targets, main


# Every network-facing tool is replaced. Tests never contact external sites.
FAKE_TOOL = r'''
import json
import os
from pathlib import Path
import sys
import time

name = Path(sys.argv[0]).name
args = sys.argv[1:]
if any('slow.example' in arg for arg in args):
    time.sleep(60)
if name == 'curl':
    if '--write-out' in args:
        version = '3' if '--http3-only' in args else '2' if '--http2' in args else '1.1'
        print('RECONLINE_HTTP_VERSION=' + version)
    elif '-I' in args:
        print('HTTP/2 200\nserver: Apache/2.4.59\ncf-ray: test\nstrict-transport-security: max-age=31536000\nalt-svc: h3=":443"')
    elif args[-1].endswith('/robots.txt'):
        print('User-agent: *\nDisallow: /private/')
    elif args[-1].endswith('/wp-content/plugins/extra-plugin/readme.txt'):
        print('=== Extra Plugin ===\nStable tag: 2.4.0')
    elif '/wp-content/plugins/' in args[-1]:
        sys.exit(22)
    elif args[-1].endswith('/readme.html'):
        print('WordPress Version 6.9.4')
    elif args[-1].endswith('/xmlrpc.php'):
        print('<methodResponse>system.listMethods</methodResponse>')
    elif args[-1].endswith(('/wp-login.php', '/feed/', '/wp-links-opml.php')):
        sys.exit(22)
    elif args[-1].endswith('/wp-json/'):
        print('{"namespaces": ["wp/v2"]}')
    else:
        print('<meta name="generator" content="WordPress 6.9.4"><script src="/wp-content/plugins/extra-plugin/app.js"></script>')
elif name == 'httpx-toolkit':
    print(json.dumps({'tech': ['WordPress:6.9.4', 'Cloudflare'], 'webserver': 'Apache/2.4.59', 'http2': True, 'status_code': 200}))
elif name == 'wafw00f':
    print('The site is behind Cloudflare WAF.')
elif name == 'whatweb':
    print('WordPress[6.9.4] Apache[2.4.59]')
elif name == 'dig':
    print('192.0.2.1')
elif name == 'wpprobe':
    Path(args[args.index('--output') + 1]).write_text(json.dumps([{'url': 'https://fast.example/',
        'plugins': {'sample-plugin': [{'version': '1.2.3'}]},
        'themes': {'sample-theme': [{'version': '2.2.0'}]}}]))
    print('scan complete')
elif name == 'searchsploit':
    results = []
    if 'Sample Plugin' in args[-1]:
        results = [{'Title': 'WordPress Plugin Sample Plugin < 2.0 - Example', 'EDB-ID': '12345', 'Codes': 'CVE-2025-0001'}]
    print(json.dumps({'RESULTS_EXPLOIT': results}))
'''


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        for name in ('curl', 'httpx-toolkit', 'wafw00f', 'whatweb', 'dig', 'wpprobe', 'searchsploit'):
            path = self.bin / name
            path.write_text(f'#!{sys.executable}\n' + textwrap.dedent(FAKE_TOOL), encoding='utf-8')
            path.chmod(0o755)
        self.env = {**os.environ, 'PATH': str(self.bin),
                    'RECONLINE_HTTPX_BINARY': str(self.bin / 'httpx-toolkit'),
                    'RECONLINE_WPPROBE_BINARY': str(self.bin / 'wpprobe')}
        self.env.pop('PYTHONPATH', None)

    def run_cli(self, *args, stdin=None, script=None):
        return subprocess.run([sys.executable, '-S', str(script or CLI / 'reconline.py'), *args],
                              cwd=self.root, env=self.env, text=True, input=stdin,
                              capture_output=True, timeout=15)

    def test_full_scan_keeps_all_feature_families_and_progress_off_stdout(self):
        result = self.run_cli('fast.example', '--format', 'json')
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['summary']['complete'], 1)
        scan = report['scans'][0]
        analysis = scan['analysis']
        self.assertEqual(set(scan['results']) & set(engine.TOOLS), set(engine.TOOLS))
        self.assertEqual(analysis['wordpress_versions'], ['6.9.4'])
        self.assertEqual(analysis['wordpress_check_status'], 'complete')
        self.assertEqual(analysis['dns_records'], ['192.0.2.1'])
        self.assertTrue(analysis['robots_found'])
        self.assertTrue(analysis['xmlrpc_accessible'])
        self.assertTrue(analysis['hsts_enabled'])
        self.assertTrue(analysis['cdn_detected'])
        self.assertTrue(analysis['waf_detected'])
        self.assertEqual(analysis['edge_confidence'], 'confirmed')
        self.assertEqual(analysis['protocol_compatibility'][2]['status'], 'supported')
        self.assertEqual(len(analysis['desync_assessments']), len(engine.DESYNC_VARIANTS))
        self.assertFalse(analysis['desync_active_validation'])
        self.assertTrue(analysis['server_dos_assessments'])
        plugins = {item['slug']: item for item in analysis['plugins_detected']}
        self.assertEqual(plugins['extra-plugin']['version'], '2.4.0')
        self.assertTrue(plugins['sample-plugin']['vulnerable'])
        self.assertEqual(analysis['themes_detected'][0]['slug'], 'sample-theme')
        self.assertIn('checks ', result.stderr)
        self.assertIn('components', result.stderr)
        self.assertIn('analysis', result.stderr)

    def test_fast_scan_skips_wordpress_but_keeps_surface_checks(self):
        result = self.run_cli('fast.example', '--fast', '--format', 'json', '--quiet')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        scan = json.loads(result.stdout)['scans'][0]
        self.assertEqual(set(scan['results']), {name for name in engine.TOOLS if not engine.is_wordpress_tool(name)})
        self.assertEqual(scan['analysis']['wordpress_check_status'], 'not_run')
        self.assertTrue(scan['analysis']['wordpress_detected'])

    def test_batch_input_deduplicates_continues_invalid_and_json_output_is_valid(self):
        (self.root / 'sites.txt').write_text('# Sites\nfast.example\n\nhttps://second.example\nftp://bad.example\n')
        result = self.run_cli('https://fast.example/', '-f', 'sites.txt', '-f', '-', '--fast',
                              '--format', 'json', '-o', 'report.json', stdin='second.example\nthird.example\n')
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, '')
        report = json.loads((self.root / 'report.json').read_text())
        self.assertEqual([scan['url'] for scan in report['scans']],
                         ['https://fast.example/', 'https://second.example/', 'https://third.example/'])
        self.assertEqual(len(report['invalid']), 1)
        self.assertEqual(report['invalid'][0]['source'], 'sites.txt:5')

    def test_text_csv_and_jsonl_stream_valid_reports(self):
        for fmt in ('text', 'csv', 'jsonl'):
            with self.subTest(fmt=fmt):
                result = self.run_cli('fast.example', '--fast', '--format', fmt)
                self.assertEqual(result.returncode, 0, result.stderr)
                if fmt == 'jsonl':
                    scan = json.loads(result.stdout.strip())
                    self.assertIn('results', scan)
                elif fmt == 'csv':
                    rows = list(csv.reader(io.StringIO(result.stdout)))
                    self.assertEqual(len(rows), 2)
                    self.assertEqual(len(rows[0]), len(rows[1]))
                    self.assertIn('Desync variant statuses and evidence', rows[0])
                else:
                    self.assertIn('Request desync prerequisites', result.stdout)
                    self.assertIn('Technologies:', result.stdout)
                    self.assertIn('not_run', result.stdout)

    def test_missing_tools_keep_partial_results_and_uncertainty(self):
        (self.bin / 'wafw00f').unlink()
        result = self.run_cli('fast.example', '--fast', '--format', 'json')
        self.assertEqual(result.returncode, 1)
        scan = json.loads(result.stdout)['scans'][0]
        self.assertEqual(scan['analysis']['scan_status'], 'partial')
        self.assertFalse(scan['analysis']['edge_checked'])
        self.assertFalse(scan['analysis']['unshielded'])
        self.assertEqual(scan['results']['waf']['error_type'], 'missing_tool')

    def test_followup_lookup_errors_produce_partial_status(self):
        (self.bin / 'searchsploit').unlink()
        result = self.run_cli('fast.example', '--format', 'json')
        self.assertEqual(result.returncode, 1)
        scan = json.loads(result.stdout)['scans'][0]
        self.assertEqual(scan['analysis']['scan_status'], 'partial')
        self.assertEqual(scan['analysis']['wordpress_check_status'], 'partial')
        self.assertIn('Searchsploit', scan['cli_errors'][0])

    def test_copied_folder_runs_without_project_or_site_packages(self):
        portable = self.root / 'elsewhere' / 'scanner'
        portable.mkdir(parents=True)
        shutil.copytree(CLI / 'reconline_cli', portable / 'reconline_cli', ignore=shutil.ignore_patterns('__pycache__'))
        shutil.copy(CLI / 'reconline.py', portable)
        result = self.run_cli('fast.example', '--fast', '--format', 'json', script=portable / 'reconline.py')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['summary']['complete'], 1)

    def test_doctor_has_no_targets_and_reports_missing_tools(self):
        result = self.run_cli('--doctor')
        self.assertEqual(result.returncode, 0)
        self.assertIn('WPProbe:', result.stdout)
        (self.bin / 'dig').unlink()
        result = self.run_cli('--doctor', '--fast')
        self.assertEqual(result.returncode, 1)
        self.assertIn('dig: MISSING', result.stdout)

    def test_bad_options_and_unreadable_files_fail_before_scanning(self):
        for args in (('--jobs', '0', 'fast.example'), ('--file', 'missing.txt'), (),
                     ('fast.example', '--output', 'missing/report.json')):
            with self.subTest(args=args):
                result = self.run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn('checks ', result.stderr)

    @unittest.skipUnless(os.name == 'posix', 'POSIX signal cancellation')
    def test_ctrl_c_retains_completed_json_and_stops_running_tools(self):
        process = subprocess.Popen([sys.executable, '-S', str(CLI / 'reconline.py'),
                                    'fast.example', 'slow.example', 'third.example', '--fast',
                                    '--jobs', '1', '--format', 'json'],
                                   cwd=self.root, env=self.env, text=True,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        def cleanup():
            if process.poll() is None:
                process.kill()
            process.communicate()
        self.addCleanup(cleanup)
        # Wait for the first scan to commit and the second one to start.
        while True:
            line = process.stderr.readline()
            self.assertTrue(line, 'CLI exited before second scan started')
            if 'slow.example' in line and '| started' in line:
                break
        time.sleep(0.2)
        started = time.monotonic()
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=8)
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(process.returncode, 130, stderr)
        report = json.loads(stdout)
        self.assertTrue(report['interrupted'])
        self.assertEqual([scan['url'] for scan in report['scans']], ['https://fast.example/'])
        self.assertEqual(report['pending'], ['https://slow.example/', 'https://third.example/'])


class UnitTests(unittest.TestCase):
    def tearDown(self):
        processes.reset()

    def test_normalization_rejects_credentials_bad_ports_and_control_characters(self):
        targets, invalid = load_targets(['example.com', 'https://example.com/', 'https://user:pass@example.org',
                                         'https://example.org:bad', 'a b.com', 'a\x1bb.com'], [], io.StringIO())
        self.assertEqual(targets, ['https://example.com/'])
        self.assertEqual(len(invalid), 4)

    def test_worker_failure_does_not_lose_other_targets(self):
        def scan(url, *_args, **_kwargs):
            if 'bad' in url:
                raise RuntimeError('test worker failure')
            return {'url': url, 'analysis': {'scan_status': 'complete'}, 'results': {}}
        output = io.StringIO()
        with patch('reconline_cli.cli.engine.scan_target', side_effect=scan), patch('sys.stdout', output):
            code = main(['good.example', 'bad.example', '--format', 'json', '--quiet'])
        self.assertEqual(code, 1)
        report = json.loads(output.getvalue())
        self.assertEqual(report['summary']['complete'], 1)
        self.assertEqual(report['summary']['errors'], 1)
        self.assertIn('test worker failure', report['scans'][1]['error'])

    def test_subprocess_timeout_and_cancel_prevent_new_work(self):
        with self.assertRaises(processes.TimeoutExpired):
            processes.run([sys.executable, '-c', 'import time; time.sleep(10)'], capture_output=True,
                          text=True, timeout=0.1)
        processes.cancel()
        from concurrent.futures import CancelledError
        with self.assertRaises(CancelledError):
            processes.run([sys.executable, '-c', 'print(1)'])

    def test_engine_snapshot_matches_web_source(self):
        if not (CLI.parent / 'app.py').exists():
            self.skipTest('standalone copy has no original web source')
        result = subprocess.run([sys.executable, str(CLI / 'tools/sync_engine.py'), '--check'],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
