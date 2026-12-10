# Reconline CLI

Copy this entire `cli` folder anywhere. It runs independently of the web app,
without Flask, a web server, or the original scan archive. Requires Python 3.10+
and the scan tools on your machine. No Python packages are required to run it
directly:

```bash
python3 /path/to/cli/reconline.py --doctor
python3 /path/to/cli/reconline.py https://example.com
python3 /path/to/cli/reconline.py example.com example.org
python3 /path/to/cli/reconline.py --file sites.txt --jobs 4
cat sites.txt | python3 /path/to/cli/reconline.py --file -
```

Use only on websites you own or are explicitly authorized to assess. Running a
scan is explicit authorization to perform the selected checks; there is no
interactive prompt. Full checks include the web app's WordPress batch marker
and XML-RPC method-list requests. There is no exploit execution, denial-of-service
traffic, or request-smuggling validation.

Full checks run by default. Use `--fast` to skip WordPress deep checks, matching
the web interface's faster mode. WordPress presence can still be discovered by
the general technology tools. Each scan is fresh; this CLI does not consult or
modify the web app's archive, queues, classes, or backups.

To install a command usable from any directory, optionally use pipx or a venv:

```bash
pipx install /path/to/cli
reconline --file sites.txt --format json --output report.json
# Or:
python3 -m venv /path/to/reconline-venv
/path/to/reconline-venv/bin/pip install /path/to/cli
/path/to/reconline-venv/bin/reconline example.com
```

## Inputs and progress

Supply any number of positional sites, repeat `--file`, or combine both. Files
contain one URL or hostname per line; blank lines and lines beginning with `#`
are ignored. Missing schemes default to HTTPS. Normalized duplicates are scanned
once. Invalid entries are reported while valid entries continue. `--jobs` allows
1–8 concurrent sites (default 2), with only that many targets submitted at a time.
Each target retains the original engine's tool and lookup concurrency limits.

Progress goes to stderr, including per-check completion, component lookup and
analysis stages, and a heartbeat every five seconds during slow stages.
`--quiet` hides those messages. Results go to stdout or `--output FILE`.
Relative list/output paths resolve against your current working directory.

## Reports

```bash
# Readable feature report, with raw tool evidence when requested:
reconline example.com --verbose
# Complete analysis and raw tool evidence for every site:
reconline --file sites.txt --format json -o results.json
# Flush one complete target per line as the batch runs:
reconline --file sites.txt --format jsonl -o results.jsonl
# Same detailed feature columns as the web archive, plus a CLI error column:
reconline --file sites.txt --format csv -o results.csv
# General feature checks only:
reconline --file sites.txt --fast
```

Text, JSONL, and CSV stream completed targets in completion order. JSON contains
`scans` in input order, `summary`, `invalid`, `interrupted`, and unfinished URLs
in `pending`, and is written when the batch finishes. JSON/JSONL preserve the
complete analysis and raw tool results. CSV is a flattened feature summary.
Output files are overwritten when supplied. No report file is created unless
you request one.

Ctrl-C stops scheduling targets, kills running tool process groups, and retains
completed results, including a valid JSON report. An in-flight bundled Python
HTTP request may take up to its 20-second timeout to return. Interrupted targets
are not reported as completed. JSONL is preferable for very long runs because
each completed target is immediately flushed, even if the process is later killed.

Exit codes: `0` means all selected checks completed (findings do not change the
exit code); `1` means an invalid target, partial/unreachable scan, worker error,
or missing tool in `--doctor`; `2` means a usage, input-file, or output error;
`130` means interrupted. Tool failures stay visible in the report rather than
being interpreted as absent features or protection.

## Same checks as the web scanner

The bundled engine preserves the web app's checks and analysis:

- Response headers, missing security headers, HSTS, robots.txt, and DNS A records.
- HTTP/1.1, HTTP/2, and HTTP/3 negotiation and advertised HTTP/3.
- ProjectDiscovery httpx/WappalyzerGo technologies, WhatWeb, CDN/WAF evidence,
  and wafw00f agreement/confidence.
- Exposed server product/version; dated local DoS advisory correlation.
- Proxy evidence, all request-desync prerequisite variants, version advisories,
  and unobservable back-end/parser requirements. These are setup-review findings.
- WordPress core discovery and monitored version ranges, WPProbe plugin/theme
  inventory and local vulnerability database, component readmes/stylesheets,
  consensus asset versions, XML-RPC, and the direct-origin version checker.
- Bounded local Searchsploit lookups with separate name hits, exact version
  queries, and version-applicable results; component CVE matches and risk score.

The advisory catalogs and monitored version ranges are bundled snapshots from
the existing app, not a live vulnerability feed. Unknown/failed checks retain the
engine's uncertainty markers; version/setup correlations are not proof of an
exploitable vulnerability.

## External tools

`--doctor` checks executable availability without contacting sites. Install:

| Tool | Purpose |
| --- | --- |
| `curl` | Headers, endpoints, HTTP negotiation; HTTP/2/3 depend on its build |
| `httpx-toolkit` | ProjectDiscovery httpx with WappalyzerGo, HTTP/2, CDN probes |
| `wafw00f` | WAF fingerprinting |
| `whatweb` | Technology discovery |
| `dig` | DNS A lookup |
| `wpprobe` | WordPress inventory and vulnerability database (full scans) |
| `searchsploit` | Local exploit database queries (full scans) |

On Kali, the relevant packages include `curl`, `httpx-toolkit`, `wafw00f`,
`whatweb`, `dnsutils`, and `exploitdb`. WPProbe is installed separately; initialize
its local database with `wpprobe update-db`. There is no automatic installation
or database download. The Python package named `httpx` is a different tool.
Missing tools produce partial results; available checks still run.

These existing environment overrides are supported:

- `RECONLINE_HTTPX_BINARY`: path/name of the ProjectDiscovery httpx executable.
- `RECONLINE_WPPROBE_BINARY`: path/name of WPProbe; otherwise PATH and
  `~/.local/bin/wpprobe` are checked.
- `RECONLINE_WPPROBE_MODE`: `stealthy` (default), `hybrid`, or `bruteforce`.
  The latter two generate additional discovery traffic.

## Development

From the original repository, `python3 cli/tools/sync_engine.py` refreshes the
bundled scan functions, constants, export helpers, and WordPress checker from
`app.py`/`version_check`. `--check` verifies parity without writing. The only
engine adaptations are progress/cancellation hooks and managed subprocesses.
The sync tool needs the original source tree; the scanner itself never does.

```bash
python3 cli/tools/sync_engine.py --check
python3 -m unittest discover -s cli/tests -v
pytest -q
```
