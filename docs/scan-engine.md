# Reconline

A local batch website exposure scanner with a storage-driven queue and archive—there is no fixed URL/client limit. Active scan concurrency remains bounded so large authorized lists do not launch every target at once. It runs:

- `curl -I`
- forced, low-impact `curl` negotiation checks for HTTP/1.1, HTTP/2, and HTTP/3
- ProjectDiscovery `httpx` (`httpx-toolkit` on Kali) with its WappalyzerGo
  technology fingerprints, HTTP/2, and CDN/WAF probes
- `wafw00f`
- [WPProbe](https://github.com/Chocapikk/wpprobe)
- `searchsploit`
- `whatweb`
- `dig`
- additional `curl` requests for WordPress evidence, XML-RPC, plugin readmes,
  and `robots.txt`

WPProbe runs a structured plugin/theme inventory and checks detected versions against
its local vulnerability database. Reconline retains every plugin returned by WPProbe,
including plugins for which no vulnerability is found. The default `stealthy` mode
uses WordPress REST API discovery and HTML theme evidence; set
`RECONLINE_WPPROBE_MODE=hybrid` for the noisier brute-force-assisted mode when that
additional traffic is authorized.
These WordPress deep checks are opt-in in the web interface because they are the
slowest scan stage. With the option off, Reconline skips WPProbe, its direct-origin
version checker, WordPress endpoint/component probes, XML-RPC, and component
Searchsploit lookups while retaining the general surface, edge, server, and
protocol checks. The selected mode is stored with the durable queue.
Every saved target receives a stable lead ID and an explicit WordPress check state:
`not_run`, `partial`, or `complete`. Fast-scan leads can be selected in the archive,
added to a separate durable WordPress queue, and upgraded later. Running that queue
requires a fresh authorization confirmation; the upgraded result keeps the same
lead ID and becomes the latest archive entry for that URL.
For every additional plugin or theme exposed by homepage assets, Reconline performs
a bounded targeted installed-file check (`readme.txt` for plugins and `style.css`
for themes). A component asset version is accepted only when two distinct assets
agree, and unresolved versions remain explicitly marked unknown.
Every detected component name is checked against the local Searchsploit database.
Each check combines a `WordPress Plugin/Theme {name}` query with an exact-name
fallback. When a component version is known, a contextual name-and-version query is also run.
Name hits, exact version-query hits, and version-applicable findings are displayed
separately so a result for an older plugin release is not attributed to the
installed release.
Plugin and theme searches also use the contextual forms `WordPress Plugin {name}`
and `WordPress Theme {name}`. Explicit title constraints such as `< 3.5`, `<= 3.5`,
`before 3.5`, and version ranges are evaluated against the detected installed
version; applicable results are highlighted in red.

It highlights WordPress versions `6.9.0`–`6.9.4` and `7.0.0`–`7.0.1`, plus targets
where neither a known CDN nor WAF fingerprint is detected.
It also records the externally visible server banner/name/version and negotiated
HTTP protocol. A dated local advisory catalog passively correlates exact disclosed
server versions and observed protocols with version-specific denial-of-service
advisories, including HTTP/2 Bomb, CONTINUATION Flood, HTTP/2 resource exhaustion,
Rapid Reset, and configuration-dependent Slowloris review. A finding is marked
affected only when both the exact version range and required protocol match;
unknown versions or configuration-dependent risks are marked review required.
Fresh scans explicitly attempt a small HEAD request using HTTP/1.1 and HTTP/2 and
a direct HTTP/3-only negotiation. A successful required-protocol negotiation can
confirm compatibility; a failed or unavailable probe stays `not confirmed` rather
than being treated as proof of safety. Saved reports are not contacted again.
No denial-of-service traffic is generated. The app also reports missing security headers, DNS A records, WordPress
presence, robots.txt availability, a simple prioritization score, filtering, and
CSV export, including server-DoS fields. The consolidated archive is filtered server-side and loaded 50 clients
at a time to keep large client lists responsive.
The archive is organized into user-created website classes. Existing, newly queued,
and newly scanned URLs default to the `avail` class; a URL keeps its assignment when
it moves from the durable queue into the archive. The browser initially loads only
class names and counts, then fetches report details after a class is selected.
Reconline also inventories the safe prerequisites for CL.0, 0.CL, H2.0,
H2.CL/H2.TE, classic CL.TE/TE.CL/TE.TE, client-side desync, and pause-based
CL.0. It records protocol compatibility, proxy-chain evidence, response
connection hints, exact Apache/HAProxy request-smuggling advisory matches, and
every back-end/parser fact that remains unobservable. It deliberately does not
send a smuggled prefix or poison a reused connection: version matches are labeled
`setup review required`, not exploit-confirmed. The complete server/setup matrix
is available in the app through `SERVER GUIDE` and at
`/docs/server-attack-compatibility.md`.
Live results and the archive can also export the current combined filter selection
as a plain-text file with one normalized URL per line. Archive URL exports are
generated server-side and include every match, not only the currently loaded page.
The detailed archive CSV is also generated server-side for every filtered match
and includes scan/manual state, server and protocol evidence, proxy evidence,
DoS findings, all desync variant prerequisites, version advisory matches, and an
explicit active-validation status.
Unfinished authorized targets are mirrored to `queue_state.json` as well as browser
session storage. Scan queues are scoped to the selected website class, and the
scanner uses the same class list as the archive (`avail` and any classes created later). Switching classes restores only that class's paused
queue. The older global queue is treated as the original `avail` queue.

## Storage durability

Each completed report is committed first to a SQLite WAL ledger under
`~/.local/share/reconline/backups`, separate from the project directory. The
large `scan_log.json` file remains the human-readable mirror, but it is replaced
only after a fully written temporary file has been flushed to disk. Rotating
`last-good` and `previous` JSON copies provide two additional recovery points.

Reconline refuses to start new scans when the archive is corrupt without a
recovery copy or when a write would consume the 512 MiB emergency disk reserve.
If a storage refusal occurs while the live queue is running, the affected target
is returned to the durable queue and the queue pauses instead of discarding it.
Queue state uses the same atomic write, file/directory flush, reserve, and rotating
backup rules. These safeguards cover application crashes, power loss, gocryptfs
write interruption, and a nearly full filesystem; they do not replace an
off-machine backup for physical disk failure.

## Run

A standalone command-line version lives in [`cli/`](../cli/README.md). Copy that
folder anywhere, then run `python3 /path/to/cli/reconline.py example.com` or
`python3 /path/to/cli/reconline.py --file sites.txt`. It includes full feature
checks, progress, bounded batch scanning, and text/JSON/JSONL/CSV reports.

```bash
python3 -m pip install -r requirements.txt
GOBIN="$HOME/.local/bin" go install github.com/Chocapikk/wpprobe@latest
WPPROBE_NO_UPDATE_CHECK=1 "$HOME/.local/bin/wpprobe" update-db
python3 app.py
```

Open <http://127.0.0.1:5050>. The command-line tools must be installed and available
on `PATH`. Use only on websites you own or are explicitly authorized to assess.

## Test

```bash
pytest -q
```
