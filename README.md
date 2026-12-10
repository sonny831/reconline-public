<div align="center">

# Reconline

### Know what your website reveals.

A local website exposure scanner with a durable batch queue, an evidence-rich report archive, and a standalone CLI.

**Python 3.10+** · **Flask** · **Local storage** · **Web + CLI**

[Quick start](#quick-start) · [Features](#features) · [CLI](#command-line) · [Documentation](#documentation)

</div>

![Reconline web interface with a batch target form, website classes, and optional WordPress checks](docs/screenshots/scanner.png)

## Features

- **Map the public surface.** Inspect response headers, DNS, server banners, technologies, robots.txt, and CDN/WAF signals from multiple engines.
- **Check protocol compatibility.** Record HTTP/1.1, HTTP/2, and direct HTTP/3 negotiation, including checks that could not be confirmed.
- **Go deeper on WordPress.** Opt into core, plugin, and theme discovery with WPProbe, component version evidence, XML-RPC checks, and local Searchsploit lookups.
- **Keep evidence together.** Expand a target to review findings, raw tool output, protocol observations, and advisory correlations.
- **Work through large lists.** Import a text file, choose bounded concurrency, pause queues, and resume work by website class.
- **Build a lasting inventory.** Save reports locally, add manual review states, filter the archive, and export matching URLs or detailed CSVs.
- **Upgrade results later.** Send saved fast-scan results to a separate WordPress queue while keeping each target's lead ID.

![Reconline exposure overview and target inventory, populated with fictional example sites](docs/screenshots/results.png)

<details>
<summary>View the per-target evidence panel</summary>

![Reconline expanded target report with server, edge, header, and protocol evidence](docs/screenshots/details.png)

</details>

*The interface previews use synthetic reports and reserved example domains.*

## Quick start

Reconline is designed for Linux. Start with Python 3.10+ and the external tools below.

From the repository root, create a virtual environment and start the web app.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open **http://127.0.0.1:5050**.

1. Choose a website class or create one.
2. Paste authorized URLs, one per line, or import a `.txt` list.
3. Confirm authorization and optionally enable **WordPress deep checks**.
4. Add the targets to the queue. Open a result for evidence, or visit **Archive** to review saved reports.

The web app binds to the loopback interface and provides a local operator workspace. It has no user authentication. Use it on a trusted machine and assess only websites you own or have explicit permission to test.

### External tools

The scan engines must be available on `PATH`.

| Tool | Used for |
| --- | --- |
| `curl` | Response headers, endpoint discovery, and protocol negotiation |
| `httpx-toolkit` | ProjectDiscovery httpx, WappalyzerGo technology detection, and CDN/WAF signals |
| `wafw00f` | WAF fingerprinting |
| `whatweb` | Website technology discovery |
| `dig` | DNS A records |
| `wpprobe` | WordPress plugin/theme inventory and its local vulnerability database |
| `searchsploit` | Local exploit database searches for detected WordPress components |

On Kali Linux, install the packaged tools.

```bash
sudo apt install curl httpx-toolkit wafw00f whatweb dnsutils exploitdb
```

For WordPress deep checks, install WPProbe with Go and initialize its database.

```bash
mkdir -p "$HOME/.local/bin"
GOBIN="$HOME/.local/bin" go install github.com/Chocapikk/wpprobe@latest
export PATH="$HOME/.local/bin:$PATH"
WPPROBE_NO_UPDATE_CHECK=1 wpprobe update-db
```

Inspect the available tools before scanning.

```bash
python3 cli/reconline.py --doctor
```

HTTP/2 and HTTP/3 checks depend on the capabilities of your `curl` build. Missing tools remain visible as operational errors in scan results. The Python package named `httpx` provides a separate HTTP client. Reconline uses ProjectDiscovery's command-line binary.

## Command line

The `cli/` folder runs independently and uses the Python standard library. Copy the whole folder to another machine with the scan tools installed.

```bash
# Inspect a single authorized site
python3 cli/reconline.py https://example.com

# Run general surface checks for a list
python3 cli/reconline.py --file sites.txt --fast --jobs 4

# Save a complete JSON report
python3 cli/reconline.py --file sites.txt --format json --output results.json

# Stream completed targets to JSONL
python3 cli/reconline.py --file sites.txt --format jsonl --output results.jsonl

# Export a CSV summary
python3 cli/reconline.py --file sites.txt --format csv --output results.csv
```

The CLI enables full WordPress checks by default. Use `--fast` for general surface checks. Its report files are independent of the web archive.

See the CLI guide for installation as `reconline`, input handling, progress, cancellation, and exit codes. [CLI documentation](cli/README.md)

## Reading the results

Findings retain the evidence and uncertainty recorded by each tool. A missing or failed check can leave a feature's status unknown.

Reconline includes dated local catalogs for server advisories and request-desynchronization prerequisites. Version and protocol matches help prioritize a setup review. The bundled catalogs are snapshots, and vendor patches, backports, and deployment configuration affect applicability.

WordPress deep checks make additional requests, including a batch endpoint marker probe and XML-RPC method discovery. WPProbe defaults to `stealthy` discovery. Its `hybrid` and `bruteforce` modes generate additional traffic.

Server DoS and desynchronization assessments use observed versions, protocol compatibility, and proxy evidence. The server guide documents the collected evidence and the setup requirements left for review. [Server compatibility guide](docs/server-attack-compatibility.md)

## Storage and configuration

The web app creates its JSON archive and queue files in the project directory. A SQLite WAL ledger and rotating JSON backups default to `~/.local/share/reconline/backups`. Writes use atomic replacement and a 512 MiB disk reserve.

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `5050` | Local web server port |
| `RECONLINE_BACKUP_DIR` | `~/.local/share/reconline/backups` | Backup directory and default ledger location |
| `RECONLINE_ARCHIVE_DB` | `<backup directory>/archive.sqlite3` | Explicit SQLite archive path |
| `RECONLINE_HTTPX_BINARY` | `httpx-toolkit` resolved from `PATH` | ProjectDiscovery httpx executable |
| `RECONLINE_WPPROBE_BINARY` | `PATH`, then `~/.local/bin/wpprobe` | WPProbe executable |
| `RECONLINE_WPPROBE_MODE` | `stealthy` | `stealthy`, `hybrid`, or `bruteforce` discovery |

Archives, queues, classes, databases, temporary scan output, and the default export filenames are covered by `.gitignore`. Keep operational reports private when publishing the source.

## Development

Install the web dependency and pytest, then run the existing checks.

```bash
python -m pip install -r requirements.txt pytest
python -m pytest -q
python -m unittest discover -s cli/tests -q
python cli/tools/sync_engine.py --check
```

Make scan-engine changes in `app.py`, then run `python cli/tools/sync_engine.py` to refresh the portable CLI engine. Run the checks again after syncing.

## Documentation

- [Scan engine and storage details](docs/scan-engine.md)
- [Server advisories and desynchronization prerequisites](docs/server-attack-compatibility.md)
- [Standalone CLI guide](cli/README.md)
- [Synthetic archive example](examples/demo-report.json)

## License

MIT. See [LICENSE](LICENSE).
