const $ = selector => document.querySelector(selector);
const form = $("#scan-form");
const urlsInput = $("#urls");
const errorBox = $("#error");
const loading = $("#loading");
const resultsSection = $("#results");
const hero = $(".hero");
const toolStrip = $(".tool-strip");
let reportData = null;
let progressTimer;
let progressEstimate = 0;
const scanQueue = [];
const liveScans = [];
const liveInvalid = [];
const activeTargets = new Set();
const forceRescanTargets = new Set();
let activeScans = 0;
let queueTotal = 0;
let maxConcurrentScans = 6;
let queuePaused = false;
const TOOL_SLOTS_PER_TARGET = 8;
const QUICK_TOOL_SLOTS_PER_TARGET = 8;
const ACTIVE_SCAN_CLASS_KEY = "reconline.active-scan-class.v1";
function currentScanClassId() {
  try {
    const params = new URLSearchParams(window.location.search);
    const requestedClass = params.get("class_id");
    if (requestedClass) {
      sessionStorage.setItem(ACTIVE_SCAN_CLASS_KEY, requestedClass);
      params.delete("class_id");
      history.replaceState(null, "", `${window.location.pathname}${params.size ? `?${params}` : ""}${window.location.hash}`);
    }
    return sessionStorage.getItem(ACTIVE_SCAN_CLASS_KEY) || "avail";
  } catch (_) {
    return "avail";
  }
}
let scanSessionId = currentScanClassId();
let QUEUE_STORAGE_KEY = `reconline.pending-scan-queue.v2.${scanSessionId}`;
const MANUAL_REVIEW_STATUSES = new Set(["not_vulnerable", "unchecked", "vulnerable"]);
const RESULTS_PER_PAGE = 50;
const ARCHIVE_PAGE_SIZE = 50;
let currentDisplayedResults = 0;
let totalResultsAvailable = 0;
let currentScans = [];
let archiveTargets = [];
let archiveNextOffset = 0;
let archiveHasMore = false;
let archiveRequestSequence = 0;
let serverFilterTimer;
let archiveRefreshTimer;
let wordpressQueueLeadIds = new Set();
let wordpressQueueRunning = false;
let archiveClasses = [];
let activeArchiveClassId = null;

function manualReviewStatus(analysis = {}) {
  if (MANUAL_REVIEW_STATUSES.has(analysis.manual_review_status)) return analysis.manual_review_status;
  return analysis.vulnerability_validated === true ? "vulnerable" : "unchecked";
}

function wordpressCheckStatus(analysis = {}) {
  return analysis.wordpress_check_status || (analysis.wordpress_checks_enabled === false ? "not_run" : "complete");
}

function setQueuePaused(paused) {
  queuePaused = paused;
  const button = $("#pause-scan");
  button.textContent = paused ? "RESUME QUEUE" : "PAUSE QUEUE";
  button.classList.toggle("paused", paused);
}

function updateActiveSessionCount(count) {
  const select = $("#scan-session-select");
  const option = [...select.options].find(item => item.value === scanSessionId);
  if (option) option.textContent = `${option.dataset.label} · ${count.toLocaleString()} waiting`;
  $("#scan-session-count").textContent = `${count.toLocaleString()} WAITING`;
}

async function loadScanClasses() {
  const response = await fetch("/api/classes", {cache: "no-store"});
  if (!response.ok) throw new Error("Website classes could not be loaded.");
  const data = await response.json();
  const classes = data.classes || [];
  if (!classes.some(item => item.id === scanSessionId)) {
    scanSessionId = classes.find(item => item.id === "avail")?.id || classes[0]?.id || "avail";
    QUEUE_STORAGE_KEY = `reconline.pending-scan-queue.v2.${scanSessionId}`;
    try { sessionStorage.setItem(ACTIVE_SCAN_CLASS_KEY, scanSessionId); } catch (_) {}
  }
  const select = $("#scan-session-select");
  select.innerHTML = classes.map(item => {
    const label = item.name;
    return `<option value="${esc(item.id)}" data-label="${esc(label)}" ${item.id === scanSessionId ? "selected" : ""}>${esc(label)} · ${Number(item.queued || 0).toLocaleString()} waiting</option>`;
  }).join("");
  const active = classes.find(item => item.id === scanSessionId);
  updateActiveSessionCount(Number(active?.queued || 0));
}

function persistQueueState() {
  const pending = [...new Set([...activeTargets, ...scanQueue])];
  updateActiveSessionCount(pending.length);
  const state = {
    session_id: scanSessionId,
    pending, paused: queuePaused, concurrency: maxConcurrentScans,
    authorized: $("#authorized").checked,
    run_wordpress_checks: $("#run-wordpress-checks").checked,
    force_rescan_urls: pending.filter(url => forceRescanTargets.has(url)),
    saved_at: new Date().toISOString()
  };
  try {
    if (!pending.length) {
      sessionStorage.removeItem(QUEUE_STORAGE_KEY);
    } else {
      sessionStorage.setItem(QUEUE_STORAGE_KEY, JSON.stringify(state));
    }
  } catch (_) {
    // Scans still work when private browsing or storage policy blocks localStorage.
  }
  fetch("/api/queue", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify(state), keepalive: true
  }).catch(() => { /* Browser storage remains the offline fallback. */ });
}

async function restoreQueueState() {
  let localState = null;
  try {
    localState = JSON.parse(sessionStorage.getItem(QUEUE_STORAGE_KEY) || "null");
  } catch (_) {
    // The server copy below can restore the queue when browser storage is unavailable.
  }
  let serverState = null;
  try {
    const response = await fetch(`/api/queue?session_id=${encodeURIComponent(scanSessionId)}`, {cache: "no-store"});
    if (response.ok) serverState = await response.json();
  } catch (_) {
    // A browser-only queue can still be restored while the server copy is unavailable.
  }
  const candidates = [localState, serverState]
    .filter(state => state && Array.isArray(state.pending))
    .sort((left, right) =>
      (Date.parse(right.client_saved_at || right.saved_at || "") || 0) -
      (Date.parse(left.client_saved_at || left.saved_at || "") || 0)
    );
  const saved = candidates[0];
  if (!saved) return;
  try {
    const pending = [...new Set(saved.pending.filter(url => typeof url === "string" && url.trim()))];
    if (!pending.length || scanQueue.length || activeScans) return;
    scanQueue.push(...pending);
    forceRescanTargets.clear();
    (saved.force_rescan_urls || [])
      .filter(url => pending.includes(url))
      .forEach(url => forceRescanTargets.add(url));
    queueTotal = pending.length;
    maxConcurrentScans = Math.max(1, Math.min(8, Number(saved.concurrency) || 6));
    $("#scan-concurrency").value = String(maxConcurrentScans);
    // Older saved queues predate this field, but could only have been created
    // after the same authorization checkbox was explicitly confirmed.
    $("#authorized").checked = saved.authorized !== false;
    $("#run-wordpress-checks").checked = saved.run_wordpress_checks === true;
    setQueuePaused(true);
    loading.classList.remove("hidden");
    loading.classList.add("live-scan");
    resultsSection.classList.remove("hidden");
    $("#scan-form button span").textContent = "ADD MORE TARGETS";
    const rescanNote = forceRescanTargets.size
      ? ` ${forceRescanTargets.size.toLocaleString()} will bypass the archive and run again with the current WordPress scanner.`
      : "";
    errorBox.textContent = `Restored ${pending.length.toLocaleString()} authorized unfinished target${pending.length === 1 ? "" : "s"} from durable queue storage.${rescanNote} Press Resume Queue to continue.`;
    updateLiveView();
    persistQueueState();
  } catch (_) {
    errorBox.textContent = "The saved queue exists but could not be restored safely.";
  }
}

function captureViewportAnchor() {
  const visible = [...document.querySelectorAll("[data-scroll-key]")]
    .map(element => ({element, rect: element.getBoundingClientRect()}))
    .filter(item => item.rect.bottom > 0 && item.rect.top < window.innerHeight)
    .sort((left, right) => Math.abs(left.rect.top - 90) - Math.abs(right.rect.top - 90));
  return visible.length
    ? {key: visible[0].element.dataset.scrollKey, top: visible[0].rect.top, scrollY: window.scrollY}
    : {key: null, top: null, scrollY: window.scrollY};
}

function restoreViewportAnchor(anchor) {
  if (!anchor) return;
  requestAnimationFrame(() => requestAnimationFrame(() => {
    const element = anchor.key
      ? [...document.querySelectorAll("[data-scroll-key]")].find(item => item.dataset.scrollKey === anchor.key)
      : null;
    const root = document.documentElement;
    const previousBehavior = root.style.scrollBehavior;
    root.style.scrollBehavior = "auto";
    if (element) window.scrollBy(0, element.getBoundingClientRect().top - anchor.top);
    else window.scrollTo(0, anchor.scrollY);
    root.style.scrollBehavior = previousBehavior;
  }));
}

function captureOpenDetails() {
  return new Map([...document.querySelectorAll(".target-report")].map(row => {
    const descendants = [...row.querySelectorAll("details")];
    return [row.dataset.scrollKey, {
      rowOpen: row.open,
      descendantIndexes: descendants.map((detail, index) => detail.open ? index : -1).filter(index => index >= 0)
    }];
  }));
}

function restoreOpenDetails(state) {
  document.querySelectorAll(".target-report").forEach(row => {
    const saved = state.get(row.dataset.scrollKey);
    if (!saved) return;
    row.open = saved.rowOpen;
    const descendants = [...row.querySelectorAll("details")];
    saved.descendantIndexes.forEach(index => {
      if (descendants[index]) descendants[index].open = true;
    });
  });
}

const toolTitles = {
  headers: "cURL / response headers", httpx: "httpx / WappalyzerGo technology + CDN/WAF profile",
  protocol_http1: "cURL / forced HTTP/1.1 compatibility",
  protocol_http2: "cURL / HTTP/2 ALPN compatibility",
  protocol_http3: "cURL / direct HTTP/3 compatibility",
  waf: "wafw00f / WAF detection", wordpress: "WPProbe / plugin and theme inventory",
  wordpress_readme: "cURL / WordPress readme verification",
  wordpress_feed: "cURL / WordPress feed verification",
  wordpress_api: "cURL / WordPress REST verification",
  wordpress_homepage: "cURL / WordPress homepage verification",
  wordpress_login: "cURL / WordPress login version signals",
  wordpress_opml: "cURL / WordPress OPML generator",
  xmlrpc: "cURL / XML-RPC accessibility check",
  plugin_kubio: "cURL / Kubio version verification",
  plugin_depicter: "cURL / Depicter version verification",
  "plugin_funnelkit-automations": "cURL / FunnelKit version verification",
  plugin_suretriggers: "cURL / OttoKit version verification",
  "plugin_really-simple-ssl": "cURL / Really Simple Security CVE check",
  "plugin_wp-file-manager": "cURL / WP File Manager CVE check",
  "plugin_backup-backup": "cURL / Backup Migration CVE check",
  "plugin_contact-form-7": "cURL / Contact Form 7 CVE check",
  plugin_revslider: "cURL / Slider Revolution CVE check",
  plugin_elementor: "cURL / Elementor CVE check",
  technology: "WhatWeb / technology fingerprint", dns: "dig / DNS records",
  robots: "cURL / robots.txt"
};

function setProgress(value, label) {
  const progress = Math.max(0, Math.min(100, Math.round(value)));
  $("#scan-progress-bar").style.width = `${progress}%`;
  $(".scan-progress").setAttribute("aria-valuenow", String(progress));
  $("#scan-progress-label").textContent = `${progress}% · ${label}`;
}

function startProgress() {
  if (progressTimer) return;
  clearInterval(progressTimer);
  progressEstimate = Math.max(progressEstimate, 1);
  progressTimer = setInterval(() => {
    if (queuePaused || !activeScans) return;
    const completed = liveScans.length + liveInvalid.length;
    const total = Math.max(queueTotal, completed + scanQueue.length + activeScans, 1);
    const completedFloor = (completed / total) * 100;
    const activeCeiling = ((completed + Math.min(activeScans, total - completed) * .9) / total) * 100;
    progressEstimate = Math.max(completedFloor, Math.min(activeCeiling, progressEstimate + Math.max(.15, (activeCeiling - progressEstimate) * .035)));
    setProgress(progressEstimate, `SCANNING ${activeScans} TARGET${activeScans === 1 ? "" : "S"}`);
  }, 1000);
}

function stopProgress(complete = false) {
  clearInterval(progressTimer);
  progressTimer = null;
  if (complete) setProgress(100, "COMPLETE");
}

function scanSummary(scans) {
  const analyses = scans.map(scan => scan.analysis);
  const scored = analyses.filter(a => a.reachable !== false);
  return {
    targets: scans.length,
    unshielded: analyses.filter(a => a.unshielded).length,
    monitored_wordpress: analyses.filter(a => affectedWordPressVersions(a).length).length,
    wordpress: analyses.filter(a => a.wordpress_detected).length,
    vulnerable_plugins: analyses.reduce((count, a) => count + (a.vulnerable_plugins?.length || 0), 0),
    cve_matches: analyses.reduce((count, a) => count + (a.vulnerable_plugins?.filter(p => (p.matched_cves ?? p.cves)?.length).length || 0) + (a.potentially_vulnerable_themes?.length || 0), 0),
    xmlrpc_accessible: analyses.filter(a => a.xmlrpc_accessible).length,
    scored_targets: scored.length,
    average_risk: scored.length ? Math.round(scored.reduce((total, a) => total + a.risk_score, 0) / scored.length) : 0,
  };
}

function updateLiveView() {
  const completed = liveScans.length + liveInvalid.length;
  const total = Math.max(queueTotal, completed + scanQueue.length + activeScans);
  const completedProgress = total ? (completed / total) * 100 : 0;
  progressEstimate = Math.max(completedProgress, Math.min(progressEstimate, 99));
  setProgress(activeScans ? progressEstimate : completedProgress, queuePaused ? "QUEUE PAUSED" : activeScans ? `SCANNING ${activeScans} TARGET${activeScans === 1 ? "" : "S"}` : scanQueue.length ? "QUEUED" : "COMPLETE");
  $("#usage-active").textContent = `${activeScans} / ${maxConcurrentScans}`;
  $("#usage-waiting").textContent = scanQueue.length;
  const wordpressChecks = $("#run-wordpress-checks").checked;
  $("#usage-tools").textContent = activeScans * (wordpressChecks ? TOOL_SLOTS_PER_TARGET : QUICK_TOOL_SLOTS_PER_TARGET);
  $("#run-wordpress-checks").disabled = activeScans > 0;
  $("#loading-copy").textContent = `${completed} of ${total} queued target${total === 1 ? "" : "s"} complete · ${scanQueue.length} waiting · ${wordpressChecks ? "WordPress deep checks enabled" : "fast mode; WordPress deep checks skipped"}.`;
  $("#usage-errors").textContent = liveInvalid.length + liveScans.reduce((count, scan) => count + (scan.analysis?.scan_usage?.tool_errors || 0) + (scan.analysis?.searchsploit_usage?.errors || 0), 0);
  if (liveScans.length) renderReport({scans: liveScans, summary: scanSummary(liveScans), invalid: liveInvalid, reused_targets: liveScans.filter(scan => scan.cached).length});
}

async function runQueuedTarget(url) {
  const forceRescan = forceRescanTargets.has(url);
  activeScans += 1;
  activeTargets.add(url);
  persistQueueState();
  updateLiveView();
  let receivedResponse = false;
  let retryableStorageFailure = false;
  try {
    const response = await fetch("/api/scan", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        urls: [url], authorized: $("#authorized").checked,
        run_wordpress_checks: $("#run-wordpress-checks").checked,
        force_rescan: forceRescan,
      })
    });
    receivedResponse = true;
    const data = await response.json();
    if (!response.ok) {
      retryableStorageFailure = response.status === 503 || response.status === 507;
      throw new Error(data.error || "The target could not be scanned.");
    }
    liveScans.push(...data.scans);
    liveInvalid.push(...data.invalid);
    forceRescanTargets.delete(url);
  } catch (error) {
    if (!receivedResponse || retryableStorageFailure) {
      if (!scanQueue.includes(url)) scanQueue.unshift(url);
      setQueuePaused(true);
      errorBox.textContent = retryableStorageFailure
        ? `${url}: ${error.message} The target was returned to the saved queue and the queue was paused to protect stored data.`
        : `${url}: the scanner became unavailable. The target was returned to the saved queue; resume when the server is available.`;
    } else {
      forceRescanTargets.delete(url);
      liveInvalid.push({target: url, error: error.message});
      errorBox.textContent = `${url}: ${error.message}`;
    }
  } finally {
    activeScans -= 1;
    activeTargets.delete(url);
    persistQueueState();
    updateLiveView();
    processQueue();
  }
}

function processQueue() {
  while (!queuePaused && $("#authorized").checked && activeScans < maxConcurrentScans && scanQueue.length) runQueuedTarget(scanQueue.shift());
  if (!activeScans && !scanQueue.length && queueTotal) {
    forceRescanTargets.clear();
    stopProgress(true);
    loading.classList.add("hidden");
    loading.classList.remove("live-scan");
    $("#scan-form button span").textContent = "ADD TO SCAN QUEUE";
    persistQueueState();
  }
}

function addToQueue(list) {
  const known = new Set([...liveScans.map(scan => scan.url), ...scanQueue, ...activeTargets]);
  const additions = list.filter(url => !known.has(url));
  if (!additions.length) { errorBox.textContent = "Those targets are already scanned or queued."; return; }
  scanQueue.push(...additions);
  queueTotal = Math.max(queueTotal, liveScans.length + liveInvalid.length + scanQueue.length + activeScans);
  progressEstimate = ((liveScans.length + liveInvalid.length) / queueTotal) * 100;
  errorBox.textContent = "";
  urlsInput.value = "";
  updateCount();
  loading.classList.remove("hidden");
  loading.classList.add("live-scan");
  resultsSection.classList.remove("hidden");
  $("#scan-form button span").textContent = "ADD MORE TARGETS";
  updateLiveView();
  persistQueueState();
  startProgress();
  processQueue();
}

function targets() {
  return [...new Set(urlsInput.value.split(/\r?\n|,/).map(v => v.trim()).filter(Boolean))];
}
function updateCount() {
  $("#target-count").textContent = `${targets().length.toLocaleString()} TARGETS`;
}
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
  })[c]);
}
function archiveClassOptions(selectedId) {
  return archiveClasses.map(item =>
    `<option value="${esc(item.id)}" ${item.id === selectedId ? "selected" : ""}>${esc(item.name)}</option>`
  ).join("");
}
function renderArchiveClasses() {
  $("#archive-class-list").innerHTML = archiveClasses.map(item => `<button class="archive-class-card ${item.id === activeArchiveClassId ? "active" : ""}" type="button" data-class-id="${esc(item.id)}" aria-pressed="${item.id === activeArchiveClassId}"><strong>${esc(item.name)}</strong><b>${item.total.toLocaleString()}</b><span>${item.scanned.toLocaleString()} SCANNED · ${item.queued.toLocaleString()} QUEUED</span></button>`).join("");
}
async function loadArchiveClasses() {
  const response = await fetch("/api/classes", {cache: "no-store"});
  if (!response.ok) throw new Error("Website classes could not be loaded.");
  const data = await response.json();
  archiveClasses = data.classes || [];
  if (activeArchiveClassId && !archiveClasses.some(item => item.id === activeArchiveClassId)) activeArchiveClassId = null;
  renderArchiveClasses();
}
function versionKey(value) {
  const parts = String(value || "").split(".");
  if (parts.length < 2 || parts.length > 3 || parts.some(part => !/^\d+$/.test(part))) return null;
  return [...parts.map(Number), ...Array(3 - parts.length).fill(0)];
}
function compareVersion(left, right) {
  for (let index = 0; index < 3; index += 1) {
    if (left[index] !== right[index]) return left[index] - right[index];
  }
  return 0;
}
function isAffectedWordPressVersion(version) {
  const candidate = versionKey(version);
  if (!candidate) return false;
  return [["6.9.0", "6.9.4"], ["7.0.0", "7.0.1"]].some(([lower, upper]) =>
    compareVersion(candidate, versionKey(lower)) >= 0 && compareVersion(candidate, versionKey(upper)) <= 0
  );
}
function affectedWordPressVersions(analysis) {
  return (analysis.wordpress_versions || []).filter(isAffectedWordPressVersion);
}
function setCard(id, value, note, tone = "") {
  const card = $(`#${id}-card`);
  card.classList.remove("warn", "good");
  if (tone) card.classList.add(tone);
  $(`#${id}-value`).textContent = value;
  $(`#${id}-note`).textContent = note;
}
function toolEvidence(scan) {
  const entries = Object.entries(scan.results || {});
  if (!entries.length) return `<p class="cached-note">This saved result was reused from the local archive. Raw tool output is not retained.</p>`;
  return entries.map(([key, item], index) => `
    <details class="accordion">
      <summary>
        <span class="tool-index">${String(index + 1).padStart(2, "0")}</span>
        <span class="tool-title">${esc(toolTitles[key] || item.display_name || key)}</span>
        <span class="tool-time">${Number(item.duration).toFixed(2)}s</span>
        <span class="tool-status ${item.ok ? "ok" : item.expected_miss ? "" : "fail"}">${item.ok ? "COMPLETE" : item.expected_miss ? "NOT FOUND" : "CHECK OUTPUT"} ↘</span>
      </summary>
      <pre><span class="command">$ ${esc(item.command)}</span>${esc(item.output)}</pre>
    </details>`).join("");
}

function exploitCounts(analysis) {
  const pluginBySlug = Object.fromEntries((analysis.plugins_detected || []).map(plugin => [plugin.slug, plugin]));
  let nameMatches = 0;
  let applicableMatches = 0;
  let versionQueryMatches = 0;
  Object.entries(analysis.plugin_exploits || {}).forEach(([slug, item]) => {
    nameMatches += item.name_matches ?? item.exploits_found ?? 0;
    applicableMatches += item.applicable_matches ?? (pluginBySlug[slug]?.vulnerable ? (item.exploits_found || 0) : 0);
    versionQueryMatches += item.version_query_matches || 0;
  });
  Object.values(analysis.theme_exploits || {}).forEach(item => {
    nameMatches += item.name_matches ?? item.exploits_found ?? 0;
    applicableMatches += item.applicable_matches ?? 0;
    versionQueryMatches += item.version_query_matches || 0;
  });
  return {nameMatches, applicableMatches, versionQueryMatches};
}

function searchsploitEvidence(analysis) {
  if (analysis.wordpress_checks_enabled === false) return `<p class="cached-note">Searchsploit component checks were skipped by the scan mode.</p>`;
  const groups = [["PLUGIN", analysis.plugin_exploits || {}], ["THEME", analysis.theme_exploits || {}]];
  const entries = groups.flatMap(([kind, values]) => Object.values(values).map(item => ({kind, ...item})));
  if (!entries.length) return `<p class="cached-note">No plugin or theme names were available for Searchsploit.</p>`;
  return `<section class="searchsploit-section"><div class="evidence-title"><h4>Searchsploit results</h4><span>WORDPRESS COMPONENT QUERY · TITLE RANGES VALIDATED</span></div>${entries.map(item => {
    const nameMatches = item.name_matches ?? item.exploits_found ?? 0;
    const applicableMatches = item.applicable_matches ?? 0;
    const versionQueryMatches = item.version_query_matches || 0;
    const status = !item.ok ? "LOOKUP ERROR" : applicableMatches ? `${applicableMatches} VERSION-APPLICABLE` : nameMatches ? `${nameMatches} NAME MATCH${nameMatches === 1 ? "" : "ES"}` : "NO NAME MATCH";
    const note = item.applicability_note || (nameMatches ? "The archived result predates version-applicability checks; treat it as a name match only." : "No exact component-name result was found.");
    return `
    <details class="exploit-group" ${item.exploits_found ? "open" : ""}>
      <summary><span>${item.kind}</span><strong>${esc(item.name)}${item.version ? ` · DETECTED ${esc(item.version)}` : " · VERSION UNKNOWN"}</strong><b class="${!item.ok ? "fail" : applicableMatches ? "applicable" : ""}">${status} ↘</b></summary>
      <div class="exploit-body"><p>WordPress query: <code>${esc(item.query)}</code>${item.duration != null ? ` · ${Number(item.duration).toFixed(2)}s` : ""}${item.exact_name_query ? `<br>Exact-name fallback: <code>${esc(item.exact_name_query)}</code>` : ""}${item.version_query ? `<br>Detected-version query: <code>${esc(item.version_query)}</code> · ${versionQueryMatches} result${versionQueryMatches === 1 ? "" : "s"}` : ""}</p>
        ${item.error ? `<p class="exploit-error">${esc(item.error)}</p>` : `<p class="exploit-applicability">${esc(note)}${item.version_query_error ? ` Version query error: ${esc(item.version_query_error)}` : ""}</p>${nameMatches ? `<ul>${item.exploits.map(exploit => `<li class="${exploit.version_applicable ? "vulnerable-exploit" : ""}"><strong>${esc(exploit.title)}</strong>${exploit.version_applicable ? `<b class="exploit-range">AFFECTS DETECTED ${esc(item.version)}${exploit.version_constraint ? ` · ${esc(exploit.version_constraint)}` : ""}</b>` : exploit.version_constraint ? `<b class="exploit-range excluded">DOES NOT MATCH DETECTED ${esc(item.version)} · ${esc(exploit.version_constraint)}</b>` : ""}<span>EDB-${esc(exploit.edb_id)} · ${esc(exploit.type || "unknown type")} · ${esc(exploit.platform || "unknown platform")}${exploit.codes ? ` · ${esc(exploit.codes)}` : ""}</span><code>${esc(exploit.path)}</code></li>`).join("")}</ul>` : `<p>No component-name matches found in the local Exploit-DB index.</p>`}`}
      </div>
    </details>`}).join("")}</section>`;
}

function componentEvidence(analysis) {
  if (analysis.wordpress_checks_enabled === false) return `<p class="cached-note">WordPress plugin and theme checks were skipped by the scan mode.</p>`;
  const groups = [["PLUGIN", analysis.plugins_detected || []], ["THEME", analysis.themes_detected || []]];
  const entries = groups.flatMap(([kind, items]) => items.map(item => ({kind, ...item})));
  if (!entries.length) return `<p class="cached-note">No plugins or themes were identified.</p>`;
  const versioned = entries.filter(item => item.version).length;
  return `<section class="component-section"><div class="evidence-title"><h4>Detected components</h4><span>${entries.length} EXACT COMPONENT${entries.length === 1 ? "" : "S"} · ${versioned}/${entries.length} VERSIONS VERIFIED</span></div><div class="component-list">${entries.map(item => {
    const wpprobeFindings = item.wpprobe_vulnerabilities || [];
    const wpprobeCves = [...new Set(wpprobeFindings.map(finding => finding.cve).filter(Boolean))];
    const versionNote = item.version
      ? (item.version_evidence || item.source || "detected")
      : item.version_lookup_error
        ? item.version_lookup_error
        : item.version_checked
          ? "Targeted version lookup completed; no reliable version header was exposed."
          : item.version_candidates?.length
            ? `Unconfirmed asset candidate: ${item.version_candidates.map(candidate => `${candidate.version} (${candidate.asset_count} asset${candidate.asset_count === 1 ? "" : "s"})`).join(", ")}`
            : "No public installed-version signal was exposed.";
    return `
    <article class="${item.vulnerable || item.potential || item.searchsploit_vulnerable ? "vulnerable-component" : ""}"><span>${item.kind}</span><strong>${esc(item.name)}</strong><b class="${item.version ? "" : "unknown"}">${item.version ? esc(item.version) : "VERSION UNKNOWN"}</b><small>${esc(item.source || "detected")} · ${esc(versionNote)}${wpprobeFindings.length ? ` · ${wpprobeFindings.length} WPPROBE FINDING${wpprobeFindings.length === 1 ? "" : "S"}${wpprobeCves.length ? ` (${esc(wpprobeCves.join(", "))})` : ""}` : ""}${item.searchsploit_vulnerable ? ` · ${item.searchsploit_applicable_matches} SEARCHSPLOIT RANGE MATCH${item.searchsploit_applicable_matches === 1 ? "" : "ES"}` : ""}</small></article>`;
  }).join("")}</div></section>`;
}

function serverDosEvidence(analysis) {
  const entries = analysis.server_dos_assessments || [];
  if (!analysis.server_name && !analysis.server_banner) {
    return `<p class="cached-note">No server product was disclosed, so version-based DoS correlation was not possible.</p>`;
  }
  if (!entries.length) {
    return `<p class="cached-note">No server DoS advisory in the local catalog matched this disclosed product. This is not proof that the server is DoS-resistant.</p>`;
  }
  const labels = {affected: "AFFECTED", review: "REVIEW REQUIRED", not_exposed: "REQUIRED PROTOCOL NOT COMPATIBLE", not_affected: "NOT AFFECTED"};
  return `<section class="server-dos-section"><div class="evidence-title"><h4>Server denial-of-service exposure</h4><span>PASSIVE VERSION + PROTOCOL CORRELATION · NO DOS TRAFFIC</span></div><div class="server-dos-list">${entries.map(item => `
    <article class="dos-assessment ${esc(item.status)}">
      <div><span>${esc(item.cve || "CONFIGURATION REVIEW")}</span><strong>${esc(item.name)}</strong><b>${esc(labels[item.status] || item.status)}</b></div>
      <p>${esc(item.attack_type)} · ${esc(item.reason)}${item.affected_ranges?.length ? ` · Advisory range: ${esc(item.affected_ranges.join(", "))}` : ""}</p>
      <dl>
        <div><dt>SERVER</dt><dd>${esc(analysis.server_name || analysis.server_banner)} ${esc(analysis.server_version || "version unknown")}</dd></div>
        <div><dt>REQUIRED PROTOCOL</dt><dd>${esc(item.requires_protocol || "Any")} · ${item.protocol_observed === true ? "COMPATIBLE" : item.protocol_observed === false ? "NOT COMPATIBLE" : "NOT CONFIRMED"}</dd></div>
        <div><dt>AMPLIFICATION</dt><dd>${esc(item.amplification || "Not published")}</dd></div>
        <div><dt>DISCLOSURE IMPACT</dt><dd>${esc(item.demo_impact || "Not published")}</dd></div>
        <div><dt>STATUS / FIX</dt><dd>${esc(item.fixed_in || "Review vendor guidance")}</dd></div>
      </dl>
      <a href="${esc(item.source_url)}" target="_blank" rel="noreferrer">${esc(item.source)} ↗</a>
    </article>`).join("")}</div><p class="dos-disclaimer">AFFECTED requires both a matching disclosed version and positively confirmed protocol compatibility. REVIEW REQUIRED means version, protocol, or configuration evidence is incomplete.</p></section>`;
}

function protocolCompatibilitySummary(analysis) {
  const labels = {supported: "supported", not_supported: "not supported", not_confirmed: "not confirmed"};
  const entries = analysis.protocol_compatibility || [];
  return entries.length
    ? entries.map(item => `${item.protocol}: ${labels[item.status] || item.status}${item.negotiated ? ` (${item.negotiated})` : ""}`).join(" · ")
    : "Dedicated compatibility probes not stored";
}

function protocolCompatibilityEvidence(analysis) {
  const entries = analysis.protocol_compatibility || [];
  if (!entries.length) {
    return `<p class="cached-note">This report predates the dedicated HTTP/1.x, HTTP/2, and HTTP/3 compatibility probes. Existing response evidence is still used positively, but absence is not treated as incompatibility.</p>`;
  }
  const labels = {supported: "SUPPORTED", not_supported: "NOT SUPPORTED", not_confirmed: "NOT CONFIRMED"};
  return `<section class="protocol-section"><div class="evidence-title"><h4>Protocol compatibility</h4><span>LOW-IMPACT NEGOTIATION CHECKS</span></div><div class="protocol-list">${entries.map(item => `
    <article class="protocol-result ${esc(item.status)}">
      <span>${esc(item.protocol)}</span><strong>${esc(labels[item.status] || item.status)}</strong><b>${esc(item.negotiated || "No protocol negotiated")}</b>
      <small>${esc(item.detail)} · ${esc(item.source)}</small>
    </article>`).join("")}</div></section>`;
}

function desyncCsv(analysis) {
  const advisories = (analysis.desync_version_advisories || []).map(item =>
    `${item.name} (${item.cve}): ${item.status}; ${item.reason}; required setup not verified: ${item.unverified_setup || item.setup || "unknown"}`
  );
  const variants = (analysis.desync_assessments || []).map(item =>
    `${item.name}: ${item.status}; ${(item.requirement_evidence || []).map(requirement => `[${requirement.status}] ${requirement.requirement}: ${requirement.evidence}`).join(", ")}`
  );
  return [...advisories, ...variants].join(" | ");
}

function desyncEvidence(analysis) {
  const surface = analysis.desync_surface || {};
  const advisories = analysis.desync_version_advisories || [];
  const variants = analysis.desync_assessments || [];
  if (!variants.length) return "";
  return `<section class="desync-section"><div class="evidence-title"><h4>CL.0 and request-desynchronization surface</h4><span>SAFE PREREQUISITES · NO SMUGGLING PAYLOAD</span></div>
    <dl class="desync-surface">
      <div><dt>FRONT-END CHAIN</dt><dd>${esc(surface.front_end_chain || "unknown")}</dd></div>
      <div><dt>CHAIN EVIDENCE</dt><dd>${esc(surface.front_end_evidence?.join(" · ") || "No proxy signal exposed")}</dd></div>
      <div><dt>CLIENT CONNECTION REUSE</dt><dd>${esc(surface.client_connection_reuse || "unknown")}</dd></div>
      <div><dt>BACK-END PROTOCOL / REUSE</dt><dd>${esc(`${surface.backend_protocol || "unknown"} · ${surface.backend_connection_reuse || "unknown"}`)}</dd></div>
      <div><dt>HTTP/2 DOWNGRADE</dt><dd>${esc(surface.http2_to_http1_downgrade || "unknown")}</dd></div>
      <div><dt>BODY / PARSER BEHAVIOR</dt><dd>${esc(`${surface.request_body_consumption || "unknown"} · ${surface.parser_agreement || "unknown"}`)}</dd></div>
    </dl>
    ${advisories.length ? `<div class="desync-version-list">${advisories.map(item => `<article class="dos-assessment ${item.status === "version_match" ? "affected" : item.status}"><div><span>${esc(item.cve)}</span><strong>${esc(item.name)}</strong><b>${item.status === "version_match" ? "VERSION MATCH · SETUP REVIEW" : "REQUIRED PROTOCOL NOT COMPATIBLE"}</b></div><p>${esc(item.reason)} · Range: ${esc(item.affected_ranges.join(", "))} · Required setup: ${esc(item.setup)}</p><a href="${esc(item.source_url)}" target="_blank" rel="noreferrer">${esc(item.source)} ↗</a></article>`).join("")}</div>` : `<p class="desync-note">No disclosed server version matched the request-smuggling advisories in the local catalog. This does not clear configuration-dependent CL.0 variants.</p>`}
    <div class="desync-variants">${variants.map(item => `<details class="desync-variant ${esc(item.status)}"><summary><span>${esc(item.name)}</span><strong>${item.status === "not_exposed" ? "REQUIRED PROTOCOL NOT COMPATIBLE" : "REVIEW REQUIRED"}</strong><b>${esc(item.requires_protocol)}</b></summary><p>${esc(item.reason)}</p><ul>${item.requirement_evidence.map(requirement => `<li><span>${esc(requirement.status)}</span><strong>${esc(requirement.requirement)}</strong><small>${esc(requirement.evidence)}</small></li>`).join("")}</ul></details>`).join("")}</div>
    <p class="dos-disclaimer">Exploit validation: NOT PERFORMED. Confirming CL.0 requires a smuggled prefix and follow-up request on a reused connection, which can poison shared production traffic. Use the SERVER GUIDE for staging requirements.</p>
  </section>`;
}

function archiveDosBadges(analysis) {
  const labels = {affected: "Affected", review: "Review required", not_exposed: "Required protocol not compatible", not_affected: "Not affected"};
  return (analysis.server_dos_assessments || []).map(item => {
    const className = item.status === "affected" ? "archive-vulnerable" : item.status === "review" ? "archive-review" : "";
    const identity = [item.name, item.cve].filter(Boolean).join(" · ");
    const compatibility = item.protocol_observed === true ? "compatible" : item.protocol_observed === false ? "not compatible" : "compatibility not confirmed";
    return `<span class="${className}">DoS: ${esc(identity)} · ${esc(item.requires_protocol || "any protocol")} ${compatibility} · ${esc(labels[item.status] || item.status)}${item.fixed_in ? ` · ${esc(item.fixed_in)}` : ""}</span>`;
  }).join("");
}

function archiveDesyncBadges(analysis) {
  const surface = analysis.desync_surface || {};
  const advisories = (analysis.desync_version_advisories || []).filter(item => item.status === "version_match");
  const reviews = (analysis.desync_assessments || []).filter(item => item.status === "review");
  const advisoryBadges = advisories.map(item => `<span class="archive-vulnerable">Request desync version match: ${esc(item.cve)} · ${esc(item.name)} · ${esc(item.server_product || analysis.server_name || "server")} ${esc(item.server_version || analysis.server_version || "version unknown")} · setup unverified: ${esc(item.unverified_setup || item.setup || "unknown")}</span>`).join("");
  const variantBadge = reviews.length ? `<span class="archive-review">CL.0 / desync review: ${esc(reviews.map(item => `${item.name} (${item.unverified_requirements?.length || 0} unverified requirements)`).join(" · "))}</span>` : "";
  const chainBadge = `<span>Request chain: ${surface.front_end_chain_detected ? `observed · ${esc(surface.front_end_evidence?.join(" · ") || "external proxy signal")}` : "not observed externally"}</span>`;
  return `${advisoryBadges}${variantBadge}${chainBadge}<span>Request-smuggling exploit validation: ${analysis.desync_active_validation ? "performed" : "NOT PERFORMED"}</span>`;
}

function serverDosCsv(analysis) {
  return (analysis.server_dos_assessments || []).map(item =>
    `${item.name}${item.cve ? ` (${item.cve})` : ""}: ${item.status}${item.fixed_in ? `; ${item.fixed_in}` : ""}`
  ).join(" | ");
}

function targetRow(scan, index) {
  const a = {
    wordpress_versions: [], target_version_matches: [], vulnerable_plugins: [], plugins_detected: [], themes_detected: [],
    potentially_vulnerable_themes: [], missing_security_headers: [], cdn_providers: [], dns_records: [],
    waf_providers: [], wafw00f_providers: [], wappalyzer_technologies: [], wappalyzer_edge_matches: [], edge_detection_sources: [],
    edge_confidence: "legacy", edge_confidence_reason: "This saved result predates dual-engine confidence checks.",
    waf_detected: false, cdn_detected: false, unshielded: false, wordpress_detected: false,
    target_version_detected: false, hsts_enabled: false, http3_supported: false, robots_found: false,
    http3_compatible: false, http3_advertised: false,
    wordpress_checks_enabled: true,
    server_banner: null, server_name: null, server_version: null, server_evidence: [],
    communication_protocol: null, communication_protocols: [], communication_protocol_evidence: [],
    protocol_compatibility: [], protocol_compatibility_checked: false,
    server_dos_assessments: [], server_dos_affected_count: 0, server_dos_review_count: 0,
    desync_surface: {}, desync_assessments: [], desync_version_advisories: [],
    desync_version_match_count: 0, desync_review_count: 0, desync_active_validation: false,
    security_headers_present: 0, security_headers_total: 0, risk_score: 0,
    plugin_exploits: {}, theme_exploits: {}, searchsploit_usage: {}, scan_usage: {},
    ...(scan.analysis || {})
  };
  const versionCheck = a.wordpress_version_check || {
    used: false,
    wordpress_detected: false,
    versions: [],
    affected: false,
    summary: "No direct-origin version check was recorded."
  };
  const exploitSummary = exploitCounts(a);
  const componentUsage = a.component_version_usage || {};
  const detectedComponents = a.plugins_detected.length + a.themes_detected.length;
  const affectedVersions = affectedWordPressVersions(a);
  const reviewStatus = manualReviewStatus(a);
  const edgeProviders = [...new Set([...a.cdn_providers, ...a.waf_providers])];
  const edgePositive = a.waf_detected || a.cdn_detected;
  const edgeSummary = edgePositive
    ? edgeProviders.join(", ") || (a.waf_detected ? "WAF detected" : "CDN detected")
    : a.unshielded
      ? "No WAF or CDN detected"
      : a.edge_checked === false ? "Could not verify both edge engines" : "No edge signal recorded";
  const scanStatus = a.scan_status || ((a.scan_usage.tool_errors || 0) >= 3 ? "partial" : "complete");
  const statusLabel = scanStatus === "unreachable" ? "TARGET UNREACHABLE" : scanStatus === "partial" ? "PARTIAL RESULT" : "COMPLETE";
  const toolErrors = a.scan_usage.errors || [];
  const version = a.wordpress_versions.length ? a.wordpress_versions.join(", ") : "—";
  const versionMarkup = a.wordpress_versions.length
    ? a.wordpress_versions.map(item => `<span class="wp-version ${isAffectedWordPressVersion(item) ? "affected" : ""}">${esc(item)}</span>`).join(", ")
    : "—";
  const leadId = scan.lead_id || "legacy";
  return `<details class="target-report" data-scroll-key="live:${esc(scan.url)}"
      data-unshielded="${a.unshielded}" data-wordpress="${a.wordpress_detected}"
      data-monitored="${affectedVersions.length > 0}" data-version="${a.wordpress_versions.length > 0}"
      data-no-cdn="${!a.cdn_detected}" data-xmlrpc="${a.xmlrpc_accessible}"
      data-plugin-alert="${a.plugins_detected.length > 0 || a.themes_detected.length > 0}"
      data-plugin-version="${a.plugins_detected.some(plugin => plugin.version)}" data-theme="${a.themes_detected.length > 0}"
      data-component-version-missing="${[...a.plugins_detected, ...a.themes_detected].some(item => !item.version)}"
      data-searchsploit-match="${exploitSummary.applicableMatches > 0}" data-searchsploit-name-match="${exploitSummary.nameMatches > 0}"
      data-searchsploit-version-match="${exploitSummary.versionQueryMatches > 0}"
      data-version-missing="${a.wordpress_detected && !a.wordpress_versions.length}"
      data-manual-status="${reviewStatus}"
      data-tool-error="${(a.scan_usage.tool_errors || 0) + (a.searchsploit_usage.errors || 0) > 0}"
      data-incomplete="${scanStatus !== "complete"}" data-risk="${a.risk_score}">
    <summary>
      <span class="tool-index">${String(index + 1).padStart(2, "0")}</span>
      <span class="target-url">${esc(scan.url)}${scan.cached ? " <small class=\"cached-tag\">CACHED</small>" : ""}</span>
      <span class="metric"><b>${a.waf_detected ? "YES" : "NO"}</b>WAF</span>
      <span class="metric"><b>${a.cdn_detected ? "YES" : "NO"}</b>CDN</span>
      <span class="metric"><b>${versionMarkup}</b>WP VERSION</span>
      <span class="metric"><b>${a.security_headers_present}/${a.security_headers_total}</b>HEADERS</span>
      <span class="metric"><b>${a.hsts_enabled ? "YES" : "NO"}</b>HSTS</span>
      <span class="metric"><b>${esc(a.communication_protocol || "—")}</b>PROTOCOL</span>
      <span class="risk-badge ${a.risk_score >= 50 ? "high" : "low"}">${a.reachable === false ? "—" : a.risk_score}</span>
      <span>↘</span>
    </summary>
    <div class="target-detail">
      <div class="finding-grid">
        <div class="finding"><small>LEAD IDENTIFIER</small><strong>${esc(leadId)} · WP CHECK ${esc(wordpressCheckStatus(a).replaceAll("_", " ").toUpperCase())}</strong></div>
        <div class="finding ${scanStatus !== "complete" ? "vulnerable" : ""}"><small>SCAN STATUS</small><strong>${statusLabel}${toolErrors.length ? ` · ${toolErrors.length} recorded operational error${toolErrors.length === 1 ? "" : "s"}` : ""}</strong></div>
        <div class="finding"><small>SCAN MODE</small><strong>${a.wordpress_checks_enabled === false ? "FAST · WordPress deep checks skipped" : "FULL · WordPress deep checks enabled"}</strong></div>
        <div class="finding"><small>EDGE PROTECTION</small><strong>${esc(edgeSummary)}${a.edge_detection_sources.length ? ` · ${esc(a.edge_detection_sources.join(" + "))}` : ""}</strong></div>
        <div class="finding ${a.edge_confidence === "single_source" || a.edge_confidence === "incomplete" ? "vulnerable" : ""}"><small>EDGE CONFIDENCE</small><strong>${esc(String(a.edge_confidence).replaceAll("_", " ").toUpperCase())} · ${esc(a.edge_confidence_reason)}</strong></div>
        <div class="finding"><small>WAPPALYZER EDGE SIGNAL</small><strong>${a.wappalyzer_edge_matches.length ? esc(a.wappalyzer_edge_matches.map(item => `${item.provider}${item.cdn && item.waf ? " CDN/WAF" : item.cdn ? " CDN" : " WAF"}`).join(", ")) : `${a.wappalyzer_technologies.length} technolog${a.wappalyzer_technologies.length === 1 ? "y" : "ies"} inspected · no edge match`}</strong></div>
        <div class="finding"><small>SERVER</small><strong>${a.server_banner ? `${esc(a.server_name || a.server_banner)}${a.server_version ? ` · ${esc(a.server_version)}` : " · version not exposed"}` : "No server banner exposed"}</strong></div>
        <div class="finding"><small>COMMUNICATION PROTOCOL</small><strong>${a.communication_protocol ? esc(a.communication_protocol) : "Not recorded"}${a.communication_protocols.length > 1 ? ` · observed ${esc(a.communication_protocols.join(", "))}` : ""} · ${esc(protocolCompatibilitySummary(a))}</strong></div>
        <div class="finding ${a.server_dos_affected_count ? "vulnerable" : ""}"><small>SERVER DOS EXPOSURE</small><strong>${a.server_dos_affected_count || 0} affected · ${a.server_dos_review_count || 0} review required · passive correlation only</strong></div>
        <div class="finding ${a.desync_version_match_count ? "vulnerable" : ""}"><small>CL.0 / REQUEST DESYNC</small><strong>${a.desync_version_match_count || 0} version advisory match${a.desync_version_match_count === 1 ? "" : "es"} · ${a.desync_review_count || 0} variants require setup review · exploit validation not performed</strong></div>
        <div class="finding"><small>WORDPRESS</small><strong>${a.wordpress_detected ? `Detected${a.wordpress_versions.length ? ` · Verified ${versionMarkup}` : " · Version not exposed"}` : "Not detected"}</strong></div>
        <div class="finding"><small>VERSION CONFIDENCE</small><strong>${a.wordpress_checks_enabled === false ? "WPProbe and direct-origin version checker were disabled" : versionCheck.used ? `Direct-origin checker used · ${versionCheck.affected ? "affected range found" : "no affected range found"}` : "No direct-origin version check was recorded"}</strong></div>
        <div class="finding"><small>MISSING HEADERS</small><strong>${a.security_headers_checked === false ? "Header check unavailable" : esc(a.missing_security_headers.join(", ") || "None")}</strong></div>
        <div class="finding"><small>HSTS / HTTP3</small><strong>HSTS ${a.hsts_enabled ? "enabled" : "disabled"} · HTTP/3 ${a.http3_compatible ? "compatibility confirmed" : a.http3_advertised ? "advertised; direct negotiation not confirmed" : "not confirmed"}</strong></div>
        <div class="finding"><small>DNS / ROBOTS</small><strong>${a.dns_records.length} A record(s) · robots.txt ${a.robots_found ? "found" : "not found"}</strong></div>
        <div class="finding plugin-finding ${(a.vulnerable_plugins.length || a.potentially_vulnerable_themes.length || exploitSummary.applicableMatches) ? "vulnerable" : ""}"><small>COMPONENTS / SEARCHSPLOIT</small><strong>${a.plugins_detected.length} plugin${a.plugins_detected.length === 1 ? "" : "s"} · ${a.themes_detected.length} theme${a.themes_detected.length === 1 ? "" : "s"} detected · ${exploitSummary.nameMatches} name match${exploitSummary.nameMatches === 1 ? "" : "es"} · ${exploitSummary.versionQueryMatches} exact version-query · ${exploitSummary.applicableMatches} version-applicable</strong></div>
        <div class="finding ${componentUsage.unknown ? "vulnerable" : ""}"><small>COMPONENT VERSION COVERAGE</small><strong>${componentUsage.detected ?? detectedComponents} detected · ${componentUsage.versioned ?? [...a.plugins_detected, ...a.themes_detected].filter(item => item.version).length} versioned · ${componentUsage.unknown ?? [...a.plugins_detected, ...a.themes_detected].filter(item => !item.version).length} unknown · ${componentUsage.executed ?? 0} targeted lookup${componentUsage.executed === 1 ? "" : "s"}</strong></div>
        <div class="finding ${a.xmlrpc_accessible ? "vulnerable" : ""}"><small>XML-RPC</small><strong>${a.xmlrpc_accessible ? "Accessible · review if not required" : "No public XML-RPC response detected"}</strong></div>
        ${exploitSummary.nameMatches ? `<div class="finding ${exploitSummary.applicableMatches ? "vulnerable" : ""}"><small>SEARCHSPLOIT CLASSIFICATION</small><strong>${exploitSummary.applicableMatches ? `${exploitSummary.applicableMatches} result${exploitSummary.applicableMatches === 1 ? "" : "s"} applicable to a detected version` : `${exploitSummary.nameMatches} component-name match${exploitSummary.nameMatches === 1 ? "" : "es"}, but none verified for the detected versions`}</strong></div>` : ""}
        <div class="finding"><small>RESOURCE USAGE</small><strong>${a.scan_usage.tools_run ?? 0} tools${a.scan_usage.tools_skipped ? ` · ${a.scan_usage.tools_skipped} skipped by mode` : ""} · ${a.scan_usage.tool_workers ?? 0} base workers · ${componentUsage.workers ?? 0} component workers · ${a.scan_usage.tool_errors ?? 0} operational errors · ${a.scan_usage.endpoint_misses ?? 0} optional endpoints absent${a.scan_usage.protocol_probes ? ` · ${a.scan_usage.protocol_probes} protocol checks: ${a.scan_usage.protocol_supported || 0} supported, ${a.scan_usage.protocol_not_supported || 0} unsupported, ${a.scan_usage.protocol_not_confirmed || 0} unconfirmed` : ""} · ${a.searchsploit_usage.executed ?? 0}/${a.searchsploit_usage.requested ?? 0} Searchsploit lookups${a.searchsploit_usage.skipped ? ` · ${a.searchsploit_usage.skipped} capped` : ""}</strong></div>
        ${toolErrors.length ? `<div class="finding vulnerable"><small>TOOL ERROR DETAILS</small><strong>${toolErrors.map(item => `${esc(toolTitles[item.tool] || item.tool)}: ${esc(item.message)}`).join(" · ")}</strong></div>` : ""}
      </div>
      ${protocolCompatibilityEvidence(a)}
      ${serverDosEvidence(a)}
      ${desyncEvidence(a)}
      ${componentEvidence(a)}
      ${searchsploitEvidence(a)}
      <fieldset class="manual-review-control" data-url="${esc(scan.url)}">
        <legend>MANUAL WEBSITE CHECK</legend>
        <label class="not-vulnerable"><input class="manual-review-input" type="radio" name="manual-review-${index}" value="not_vulnerable" ${reviewStatus === "not_vulnerable" ? "checked" : ""}><span></span>NOT VULNERABLE</label>
        <label class="unchecked"><input class="manual-review-input" type="radio" name="manual-review-${index}" value="unchecked" ${reviewStatus === "unchecked" ? "checked" : ""}><span></span>NOT CHECKED</label>
        <label class="vulnerable"><input class="manual-review-input" type="radio" name="manual-review-${index}" value="vulnerable" ${reviewStatus === "vulnerable" ? "checked" : ""}><span></span>VULNERABLE</label>
      </fieldset>
      ${toolEvidence(scan)}
    </div>
  </details>`;
}
function renderReport(data) {
  const viewport = captureViewportAnchor();
  const openDetails = captureOpenDetails();
  reportData = data;
  const s = data.summary;
  const saved = data.stored_report ? " · SAVED LOCALLY" : data.reused_targets ? " · REUSED FROM ARCHIVE" : "";
  $("#result-url").textContent = `${s.targets} VALID TARGET${s.targets === 1 ? "" : "S"} · ${data.invalid.length} SKIPPED${saved}`;

  applyFilter();
  restoreOpenDetails(openDetails);
  scheduleArchiveRefresh();
  restoreViewportAnchor(viewport);
}

function scheduleArchiveRefresh() {
  clearTimeout(archiveRefreshTimer);
  archiveRefreshTimer = setTimeout(async () => {
    await loadArchiveClasses().catch(() => {});
    await loadArchive();
  }, 1800);
}

function loadMoreResults() {
  const startIndex = currentDisplayedResults;
  const endIndex = Math.min(currentDisplayedResults + RESULTS_PER_PAGE, currentScans.length);
  const newResults = currentScans.slice(startIndex, endIndex);

  const resultsContainer = $("#batch-results");
  if (startIndex === 0) {
    resultsContainer.innerHTML = "";
  }

  resultsContainer.insertAdjacentHTML("beforeend", newResults.map((scan, index) => targetRow(scan, startIndex + index)).join(""));
  currentDisplayedResults = endIndex;

  const existingBtn = document.querySelector("#load-more-results");
  if (existingBtn) existingBtn.remove();

  if (currentDisplayedResults < totalResultsAvailable) {
    const btn = document.createElement("button");
    btn.id = "load-more-results";
    btn.className = "secondary";
    const remaining = totalResultsAvailable - currentDisplayedResults;
    btn.textContent = `LOAD MORE (${Math.min(RESULTS_PER_PAGE, remaining)} of ${remaining} remaining)`;
    btn.addEventListener("click", loadMoreResults);
    resultsContainer.parentNode.insertBefore(btn, resultsContainer.nextSibling);
  }
  if (totalResultsAvailable) {
    $("#inventory-copy").textContent = `Loaded ${currentDisplayedResults.toLocaleString()} of ${totalResultsAvailable.toLocaleString()} matching target${totalResultsAvailable === 1 ? "" : "s"}. Open a row for detailed findings and evidence.`;
  }
}

function archiveRow(target) {
  if (target.queue_status === "queued") {
    return `<article class="archive-target-row archive-queued-row" data-scroll-key="archive:${esc(target.url)}">
      <div><strong>${esc(target.url)}</strong><span class="archive-date">WAITING IN SCAN QUEUE</span></div>
      <span><b>—</b> RISK</span><span><b>—</b> UNSHIELDED</span><span><b>—</b> WORDPRESS</span><span><b>—</b> PLUGIN ALERTS</span>
      <div class="archive-findings"><span class="archive-queued">QUEUED · scan results are not available yet</span><label class="archive-class-control">CLASS<select class="archive-class-select" data-url="${esc(target.url)}" data-previous-class="${esc(target.class_id || "avail")}">${archiveClassOptions(target.class_id || "avail")}</select></label></div>
    </article>`;
  }
  const a = {
    wordpress_versions: [], target_version_matches: [], vulnerable_plugins: [], plugins_detected: [], themes_detected: [],
    potentially_vulnerable_themes: [], missing_security_headers: [], cdn_providers: [],
    waf_providers: [], wafw00f_providers: [], wappalyzer_technologies: [], wappalyzer_edge_matches: [], edge_detection_sources: [],
    edge_confidence: "legacy", edge_confidence_reason: "Saved before dual-engine checks.",
    server_banner: null, server_name: null, server_version: null,
    communication_protocol: null, communication_protocols: [],
    protocol_compatibility: [], protocol_compatibility_checked: false,
    server_dos_assessments: [], server_dos_affected_count: 0, server_dos_review_count: 0,
    desync_surface: {}, desync_assessments: [], desync_version_advisories: [],
    desync_version_match_count: 0, desync_review_count: 0,
    waf_detected: false, cdn_detected: false, wordpress_detected: false, xmlrpc_accessible: false,
    unshielded: false, risk_score: 0, vulnerability_validated: false, ...(target.analysis || {})
  };
  const date = new Date(target.timestamp);
  const timestamp = Number.isNaN(date.getTime()) ? target.timestamp : date.toLocaleString([], {
    month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit"
  });
  const versions = a.wordpress_versions.length
    ? `WordPress ${a.wordpress_versions.map(version => `<span class="wp-version ${isAffectedWordPressVersion(version) ? "affected" : ""}">${esc(version)}</span>`).join(", ")}`
    : a.wordpress_detected ? "WordPress detected · version not exposed" : "No WordPress signal";
  const pluginAlerts = a.vulnerable_plugins.map(plugin => `${(plugin.matched_cves ?? plugin.cves)?.join(", ") || (plugin.searchsploit_vulnerable ? "Searchsploit version range" : "Plugin advisory")}: ${plugin.name} ${plugin.version}`).join(" · ");
  const plugins = pluginAlerts || (a.plugins_detected.length ? `Plugins: ${a.plugins_detected.map(plugin => `${plugin.name}${plugin.version ? ` ${plugin.version}` : " · version unknown"}`).join(", ")}` : "No plugin identified");
  const themes = a.themes_detected.length ? `Themes: ${a.themes_detected.map(theme => `${theme.name}${theme.version ? ` ${theme.version}` : ""}`).join(", ")}` : "No theme identified";
  const exploitSummary = exploitCounts(a);
  const scanStatus = a.scan_status || ((a.scan_usage?.tool_errors || 0) >= 3 ? "partial" : "complete");
  const toolIssues = (a.scan_usage?.errors || []).map(item => `${toolTitles[item.tool] || item.tool}: ${item.message}`).join(" · ");
  const archiveComponents = [...a.plugins_detected, ...a.themes_detected];
  const versionedComponents = archiveComponents.filter(item => item.version).length;
  const edgeProviders = [...new Set([...a.cdn_providers, ...a.waf_providers])];
  const edge = a.unshielded ? "No WAF or CDN detected" : [a.waf_detected && "WAF detected", a.cdn_detected && "CDN detected", edgeProviders.join(", ")].filter(Boolean).join(" · ");
  const headers = a.missing_security_headers.length ? `Missing: ${a.missing_security_headers.join(", ")}` : "Security headers complete";
  const reviewStatus = manualReviewStatus(a);
  const reviewLabel = {not_vulnerable: "Not vulnerable", unchecked: "Not checked", vulnerable: "Vulnerable"}[reviewStatus];
  const leadId = target.lead_id || "legacy";
  const wordpressPending = a.wordpress_checks_enabled === false;
  const wordpressStatus = wordpressCheckStatus(a);
  const alreadyQueued = wordpressQueueLeadIds.has(leadId);
  const queueControl = wordpressPending
    ? `<label class="archive-wp-queue-control"><input class="archive-wp-select" type="checkbox" value="${esc(leadId)}" ${alreadyQueued ? "checked disabled" : ""}><span></span>${alreadyQueued ? "WP CHECK QUEUED" : "SELECT FOR WP QUEUE"}</label>`
    : `<span class="archive-wp-complete">WP CHECK: ${esc(wordpressStatus.toUpperCase())}</span>`;
  return `<article class="archive-target-row" data-scroll-key="archive:${esc(target.url)}" data-manual-status="${reviewStatus}">
    <div><strong>${esc(target.url)}</strong><span class="archive-date">${esc(timestamp)} · LEAD ${esc(leadId)}</span></div>
    <span><b>${a.reachable === false ? "—" : `${a.risk_score}/100`}</b> RISK</span>
    <span><b>${a.unshielded ? "YES" : "NO"}</b> UNSHIELDED</span>
    <span><b>${a.wordpress_detected ? "YES" : "NO"}</b> WORDPRESS</span>
    <span><b>${a.vulnerable_plugins?.length || 0}</b> PLUGIN ALERTS</span>
    <div class="archive-findings"><span>Scan: ${scanStatus === "complete" ? "complete" : scanStatus === "unreachable" ? "target unreachable" : "partial result"}</span><span>WordPress deep check: ${esc(wordpressStatus.replaceAll("_", " ").toUpperCase())}</span>${queueControl}${toolIssues ? `<span>Tool errors: ${esc(toolIssues)}</span>` : ""}<span>Server: ${a.server_banner ? `${esc(a.server_name || a.server_banner)}${a.server_version ? ` ${esc(a.server_version)}` : " · version unknown"}` : "not exposed"}</span><span>Protocol: ${esc(a.communication_protocol || "not recorded")}</span><span>Compatibility: ${esc(protocolCompatibilitySummary(a))}</span>${archiveDosBadges(a)}${archiveDesyncBadges(a)}<span>${versions}</span><span>Component versions: ${versionedComponents}/${archiveComponents.length} verified${a.component_version_usage?.executed ? ` · ${a.component_version_usage.executed} targeted lookups` : ""}</span><span>${esc(edge)}</span><span>Edge confidence: ${esc(String(a.edge_confidence).replaceAll("_", " "))}</span>${a.wappalyzer_edge_matches.length ? `<span>Wappalyzer: ${esc(a.wappalyzer_edge_matches.map(item => item.provider).join(", "))}</span>` : ""}${a.wafw00f_providers.length ? `<span>wafw00f: ${esc(a.wafw00f_providers.join(", "))}</span>` : ""}<span>${esc(plugins)}</span><span>${esc(themes)}</span><span class="${exploitSummary.applicableMatches ? "archive-vulnerable" : ""}">Searchsploit: ${exploitSummary.nameMatches} name match${exploitSummary.nameMatches === 1 ? "" : "es"} · ${exploitSummary.versionQueryMatches} exact detected-version · ${exploitSummary.applicableMatches} version-applicable</span><span>${a.xmlrpc_accessible ? "XML-RPC accessible" : "XML-RPC not detected"}</span><span>${esc(headers)}</span><span class="manual-status ${reviewStatus}">Manual: ${reviewLabel}</span><label class="archive-class-control">CLASS<select class="archive-class-select" data-url="${esc(target.url)}" data-previous-class="${esc(target.class_id || "avail")}">${archiveClassOptions(target.class_id || "avail")}</select></label><label class="archive-manual-control">MANUAL CHECK<select class="archive-manual-status" data-url="${esc(target.url)}" data-previous-status="${reviewStatus}"><option value="not_vulnerable" ${reviewStatus === "not_vulnerable" ? "selected" : ""}>NOT VULNERABLE</option><option value="unchecked" ${reviewStatus === "unchecked" ? "selected" : ""}>NOT CHECKED</option><option value="vulnerable" ${reviewStatus === "vulnerable" ? "selected" : ""}>VULNERABLE</option></select></label></div>
  </article>`;
}

async function loadArchive({append = false} = {}) {
  const output = $("#archive-results");
  const copy = $("#archive-copy");
  const loadMore = $("#archive-load-more");
  if (!activeArchiveClassId) {
    output.innerHTML = `<p class="archive-empty">Select a class above to load its websites.</p>`;
    loadMore.classList.add("hidden");
    return;
  }
  const requestId = ++archiveRequestSequence;
  if (!append) {
    archiveTargets = [];
    archiveNextOffset = 0;
    archiveHasMore = false;
    loadMore.classList.add("hidden");
    output.innerHTML = `<p class="archive-empty">Loading saved reports…</p>`;
  }
  loadMore.disabled = true;
  try {
    const filters = selectedFilters("#archive-filter");
    const params = new URLSearchParams({
      filter: filters.join(",") || "all",
      server_query: $("#archive-server-query").value.trim(),
      class_id: activeArchiveClassId,
      limit: String(ARCHIVE_PAGE_SIZE),
      offset: String(append ? archiveNextOffset : 0),
    });
    const response = await fetch(`/api/history?${params}`, {cache: "no-store"});
    if (!response.ok) throw new Error("Archive unavailable");
    const data = await response.json();
    await refreshWordpressQueue();
    if (requestId !== archiveRequestSequence) return;
    const targets = data.targets || [];
    archiveTargets = append ? [...archiveTargets, ...targets] : targets;
    archiveNextOffset = data.next_offset;
    archiveHasMore = data.has_more;
    const health = data.health_counts || {};
    const storage = data.storage || {};
    const activeClass = archiveClasses.find(item => item.id === activeArchiveClassId);
    $("#archive-filter-count").textContent = `${data.filtered_total.toLocaleString()} MATCHING / ${data.total_targets.toLocaleString()} IN ${String(activeClass?.name || "CLASS").toUpperCase()}`;
    copy.textContent = storage.recovery_required
      ? "ARCHIVE RECOVERY REQUIRED · new scans are blocked to preserve recoverable data."
      : `${archiveTargets.length.toLocaleString()} loaded of ${data.filtered_total.toLocaleString()} matching websites in ${activeClass?.name || "this class"} · ${health.queued || 0} queued · ${health.complete || 0} complete · ${health.partial || 0} partial · ${health.unreachable || 0} unreachable · ${health.legacy || 0} legacy${storage.using_backup ? " · restored from last-good backup" : ""}.`;
    const viewport = captureViewportAnchor();
    if (append) {
      output.querySelector(".archive-inventory")?.insertAdjacentHTML("beforeend", targets.map(archiveRow).join(""));
    } else {
      output.innerHTML = targets.length
        ? `<div class="archive-inventory">${targets.map(archiveRow).join("")}</div>`
        : `<p class="archive-empty">${storage.recovery_required ? "The archive file is empty or corrupt. Recovery is required before scanning can resume." : "No saved reports match this filter."}</p>`;
    }
    if (archiveHasMore) {
      const remaining = data.filtered_total - archiveNextOffset;
      loadMore.textContent = `LOAD ${Math.min(ARCHIVE_PAGE_SIZE, remaining).toLocaleString()} MORE · ${remaining.toLocaleString()} REMAINING`;
      loadMore.classList.remove("hidden");
    } else {
      loadMore.classList.add("hidden");
    }
    restoreViewportAnchor(viewport);
  } catch (_) {
    if (requestId !== archiveRequestSequence) return;
    copy.textContent = "Saved reports could not be loaded.";
    $("#archive-filter-count").textContent = "— CLIENTS";
    if (!append) output.innerHTML = `<p class="archive-empty">Archive unavailable.</p>`;
  } finally {
    if (requestId === archiveRequestSequence) loadMore.disabled = false;
  }
}

function scanMatchesCurrentFilters(scan) {
  const filters = selectedFilters("#result-filter");
  const manualFilters = new Set(filters.filter(filter => filter.startsWith("manual_")).map(filter => filter.slice(7)));
  const findingFilters = filters.filter(filter => !filter.startsWith("manual_"));
  const a = scan.analysis || {};
  const components = [...(a.plugins_detected || []), ...(a.themes_detected || [])];
  const exploitSummary = exploitCounts(a);
  const protocols = new Set(a.communication_protocols || []);
  if (a.communication_protocol) protocols.add(a.communication_protocol);
  const checks = {
    unshielded: a.unshielded === true, no_cdn: a.cdn_detected === false,
    wordpress: a.wordpress_detected === true, wp_not_run: a.wordpress_checks_enabled === false,
    version: Boolean(a.wordpress_versions?.length),
    monitored: affectedWordPressVersions(a).length > 0, xmlrpc: a.xmlrpc_accessible === true,
    plugin_alert: components.length > 0, high: Number(a.risk_score || 0) >= 50,
    plugin_version: (a.plugins_detected || []).some(plugin => plugin.version),
    theme: Boolean(a.themes_detected?.length), component_version_missing: components.some(item => !item.version),
    searchsploit_match: exploitSummary.applicableMatches > 0,
    searchsploit_name_match: exploitSummary.nameMatches > 0,
    searchsploit_version_match: exploitSummary.versionQueryMatches > 0,
    version_missing: a.wordpress_detected === true && !a.wordpress_versions?.length,
    server_version: Boolean(a.server_version),
    dos_affected: Number(a.server_dos_affected_count || 0) > 0,
    dos_review: Number(a.server_dos_review_count || 0) > 0,
    http2_bomb: (a.server_dos_assessments || []).some(item => item.key?.startsWith("http2-bomb") && item.status === "affected"),
    desync_review: Number(a.desync_review_count || 0) > 0,
    desync_version_match: Number(a.desync_version_match_count || 0) > 0,
    cl0_review: (a.desync_assessments || []).some(item => ["cl0", "client-side", "pause-based"].includes(item.key) && item.status === "review"),
    h2_desync_review: (a.desync_assessments || []).some(item => ["h2-zero", "h2-cl"].includes(item.key) && item.status === "review"),
    proxy_chain: a.desync_surface?.front_end_chain_detected === true,
    protocol_http1: [...protocols].some(protocol => protocol.startsWith("HTTP/1")),
    protocol_http2: protocols.has("HTTP/2"), protocol_http3: protocols.has("HTTP/3"),
    tool_error: Number(a.scan_usage?.tool_errors || 0) + Number(a.searchsploit_usage?.errors || 0) > 0,
    incomplete: a.scan_status === "partial" || a.scan_status === "unreachable" ||
      (!a.scan_status && Number(a.scan_usage?.tool_errors || 0) >= 3),
  };
  const serverQuery = $("#result-server-query").value.trim().toLowerCase();
  const serverHaystack = [a.server_banner, a.server_name, a.server_version].filter(Boolean).join(" ").toLowerCase();
  return findingFilters.every(filter => checks[filter]) &&
    (!manualFilters.size || manualFilters.has(manualReviewStatus(a))) &&
    (!serverQuery || serverHaystack.includes(serverQuery));
}

function applyFilter() {
  currentScans = reportData?.scans.filter(scanMatchesCurrentFilters) || [];
  currentDisplayedResults = 0;
  totalResultsAvailable = currentScans.length;
  document.querySelector("#load-more-results")?.remove();
  loadMoreResults();
  const total = reportData?.scans.length || 0;
  $("#result-filter-count").textContent = `${currentScans.length.toLocaleString()} MATCHING / ${total.toLocaleString()} CLIENTS`;
  const summary = scanSummary(visibleScans());
  setCard("version", summary.monitored_wordpress, "Targets matching the monitored version ranges", summary.monitored_wordpress ? "warn" : "");
  setCard("waf", summary.unshielded, "Targets with neither WAF nor CDN detected", summary.unshielded ? "warn" : "good");
  setCard("cdn", summary.cve_matches, `${summary.xmlrpc_accessible} target${summary.xmlrpc_accessible === 1 ? "" : "s"} with XML-RPC accessible`, summary.cve_matches ? "warn" : "good");
  setCard("exposure", `${summary.average_risk}/100`, summary.scored_targets ? `Average across ${summary.scored_targets} reachable displayed target${summary.scored_targets === 1 ? "" : "s"}` : "No reachable displayed targets to score", summary.average_risk >= 50 ? "warn" : "good");
  $("#inventory-copy").textContent = currentScans.length
    ? `Loaded ${currentDisplayedResults.toLocaleString()} of ${currentScans.length.toLocaleString()} matching target${currentScans.length === 1 ? "" : "s"}. Open a row for detailed findings and evidence.`
    : "No targets match this filter. Choose another view to see the scan results.";
}

function selectedFilters(selector) {
  return [...document.querySelectorAll(`${selector} input:checked`)].map(input => input.value);
}

function visibleScans() {
  return currentScans;
}

async function saveManualReview(url, status) {
  const response = await fetch("/api/history/validation", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({url, status})
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "Could not save the manual website check.");
  return data;
}

async function refreshWordpressQueue() {
  const response = await fetch("/api/wordpress-queue", {cache: "no-store"});
  if (!response.ok) throw new Error("The WordPress queue is unavailable.");
  const data = await response.json();
  wordpressQueueLeadIds = new Set((data.pending || []).map(item => item.lead_id));
  const count = $("#wp-queue-count");
  if (count) count.textContent = String(data.count || 0);
  return data;
}

$("#scan-session-select").addEventListener("change", event => {
  if (!event.target.value || event.target.value === scanSessionId) return;
  persistQueueState();
  try {
    sessionStorage.setItem(ACTIVE_SCAN_CLASS_KEY, event.target.value);
  } catch (_) {
    errorBox.textContent = "This browser could not switch classes because session storage is unavailable.";
    event.target.value = scanSessionId;
    return;
  }
  window.location.assign("/");
});
$("#new-scan-class").addEventListener("click", async event => {
  const input = $("#new-scan-class-name");
  const name = input.value.trim();
  if (!name) {
    errorBox.textContent = "Enter a name for the new client class.";
    input.focus();
    return;
  }
  event.currentTarget.disabled = true;
  try {
    const response = await fetch("/api/classes", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({name})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The class could not be created.");
    persistQueueState();
    sessionStorage.setItem(ACTIVE_SCAN_CLASS_KEY, data.id);
    window.location.assign("/");
  } catch (error) {
    errorBox.textContent = error.message;
    event.currentTarget.disabled = false;
  }
});
urlsInput.addEventListener("input", updateCount);
$("#target-file").addEventListener("change", async event => {
  const file = event.target.files[0];
  if (!file) return;
  urlsInput.value = await file.text();
  updateCount();
});
$("#result-filter").addEventListener("change", applyFilter);
$("#result-server-query").addEventListener("input", () => {
  clearTimeout(serverFilterTimer);
  serverFilterTimer = setTimeout(applyFilter, 180);
});
$("#clear-result-filters").addEventListener("click", () => {
  document.querySelectorAll("#result-filter input").forEach(input => { input.checked = false; });
  $("#result-server-query").value = "";
  applyFilter();
});
$("#archive-class-list").addEventListener("click", event => {
  const card = event.target.closest(".archive-class-card");
  if (!card) return;
  activeArchiveClassId = card.dataset.classId;
  renderArchiveClasses();
  loadArchive();
});
$("#archive-class-form").addEventListener("submit", async event => {
  event.preventDefault();
  const input = $("#archive-class-name");
  const button = event.currentTarget.querySelector("button");
  button.disabled = true;
  try {
    const response = await fetch("/api/classes", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({name: input.value})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The class could not be created.");
    input.value = "";
    activeArchiveClassId = data.id;
    await loadArchiveClasses();
    await loadArchive();
  } catch (error) {
    errorBox.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});
$("#archive-filter").addEventListener("change", loadArchive);
$("#archive-server-query").addEventListener("input", () => {
  clearTimeout(serverFilterTimer);
  serverFilterTimer = setTimeout(() => loadArchive(), 250);
});
$("#clear-archive-filters").addEventListener("click", () => {
  document.querySelectorAll("#archive-filter input").forEach(input => { input.checked = false; });
  $("#archive-server-query").value = "";
  loadArchive();
});
$("#refresh-archive").addEventListener("click", async () => {
  await loadArchiveClasses();
  await loadArchive();
});
$("#archive-load-more").addEventListener("click", () => loadArchive({append: true}));
$("#queue-selected-wp").addEventListener("click", async event => {
  const leadIds = [...document.querySelectorAll(".archive-wp-select:checked:not(:disabled)")]
    .map(input => input.value);
  if (!leadIds.length) {
    errorBox.textContent = "Select at least one lead whose WordPress check has not run.";
    return;
  }
  event.currentTarget.disabled = true;
  try {
    const response = await fetch("/api/wordpress-queue", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({lead_ids: leadIds})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "The leads could not be queued.");
    errorBox.textContent = `Added ${data.added.length.toLocaleString()} lead${data.added.length === 1 ? "" : "s"} to the durable WordPress queue.`;
    await loadArchive();
  } catch (error) {
    errorBox.textContent = error.message;
  } finally {
    event.currentTarget.disabled = false;
  }
});

$("#run-wp-queue").addEventListener("click", async event => {
  if (wordpressQueueRunning) return;
  if (!$("#authorized").checked) {
    errorBox.textContent = "Confirm that you are authorized before running the queued WordPress checks.";
    return;
  }
  wordpressQueueRunning = true;
  const button = event.currentTarget;
  button.disabled = true;
  let completed = 0;
  try {
    while (true) {
      button.textContent = `RUNNING WP QUEUE · ${completed.toLocaleString()} COMPLETE`;
      const response = await fetch("/api/wordpress-queue/run-next", {
        method: "POST", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({authorized: true})
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "A queued WordPress check failed.");
      if (data.empty) break;
      completed += 1;
      $("#wp-queue-count").textContent = String(data.count || 0);
      errorBox.textContent = `Completed WordPress check for lead ${data.lead_id} · ${data.count} remaining.`;
    }
    errorBox.textContent = `WordPress queue complete · ${completed.toLocaleString()} lead${completed === 1 ? "" : "s"} upgraded.`;
    await loadArchive();
  } catch (error) {
    errorBox.textContent = error.message;
    await refreshWordpressQueue().catch(() => {});
  } finally {
    wordpressQueueRunning = false;
    button.disabled = false;
    button.innerHTML = `RUN WP QUEUE · <span id="wp-queue-count">${wordpressQueueLeadIds.size}</span>`;
  }
});
$("#scan-concurrency").addEventListener("change", event => {
  maxConcurrentScans = Math.max(1, Math.min(8, Number(event.target.value) || 6));
  persistQueueState();
  updateLiveView();
  processQueue();
});
$("#pause-scan").addEventListener("click", event => {
  if (queuePaused && !$("#authorized").checked) {
    errorBox.textContent = "Confirm that you are authorized to scan the restored targets before resuming.";
    return;
  }
  setQueuePaused(!queuePaused);
  persistQueueState();
  updateLiveView();
  if (!queuePaused) {
    errorBox.textContent = "";
    startProgress();
    processQueue();
  }
});
$("#batch-results").addEventListener("change", async event => {
  if (!event.target.matches(".manual-review-input")) return;
  const input = event.target;
  const fieldset = input.closest(".manual-review-control");
  const url = fieldset.dataset.url;
  const scan = reportData?.scans.find(item => item.url === url);
  const previousStatus = manualReviewStatus(scan?.analysis || {});
  fieldset.disabled = true;
  try {
    await saveManualReview(url, input.value);
    if (scan) {
      scan.analysis.manual_review_status = input.value;
      scan.analysis.vulnerability_validated = input.value === "vulnerable";
    }
    fieldset.closest(".target-report").dataset.manualStatus = input.value;
    applyFilter();
    loadArchive();
  } catch (error) {
    const previousInput = fieldset.querySelector(`input[value="${previousStatus}"]`);
    if (previousInput) previousInput.checked = true;
    errorBox.textContent = error.message;
  } finally {
    fieldset.disabled = false;
  }
});

$("#archive-results").addEventListener("change", async event => {
  if (event.target.matches(".archive-class-select")) {
    const select = event.target;
    const previousClass = select.dataset.previousClass || "avail";
    select.disabled = true;
    try {
      const response = await fetch("/api/classes/assignment", {
        method: "PATCH", headers: {"Content-Type": "application/json"},
        body: JSON.stringify({url: select.dataset.url, class_id: select.value})
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "The website could not be moved.");
      await loadArchiveClasses();
      await loadArchive();
    } catch (error) {
      select.value = previousClass;
      errorBox.textContent = error.message;
    } finally {
      select.disabled = false;
    }
    return;
  }
  if (!event.target.matches(".archive-manual-status")) return;
  const select = event.target;
  const previousStatus = select.dataset.previousStatus || "unchecked";
  select.disabled = true;
  try {
    await saveManualReview(select.dataset.url, select.value);
    select.dataset.previousStatus = select.value;
    const scan = reportData?.scans.find(item => item.url === select.dataset.url);
    if (scan) {
      scan.analysis.manual_review_status = select.value;
      scan.analysis.vulnerability_validated = select.value === "vulnerable";
      const liveRow = [...document.querySelectorAll(".target-report")]
        .find(row => row.dataset.scrollKey === `live:${select.dataset.url}`);
      if (liveRow) {
        liveRow.dataset.manualStatus = select.value;
        const liveInput = liveRow.querySelector(`.manual-review-input[value="${select.value}"]`);
        if (liveInput) liveInput.checked = true;
      }
    }
    await loadArchive();
    if (reportData) applyFilter();
  } catch (error) {
    select.value = previousStatus;
    errorBox.textContent = error.message;
  } finally {
    select.disabled = false;
  }
});

form.addEventListener("submit", event => {
  event.preventDefault();
  const list = targets();
  if (!list.length) { errorBox.textContent = "Enter at least one website URL."; return; }
  if (!$("#authorized").checked) { errorBox.textContent = "Confirm that you are authorized to scan these targets."; return; }
  addToQueue(list);
});

$("#authorized").addEventListener("change", () => {
  if (!queuePaused) processQueue();
});
$("#run-wordpress-checks").addEventListener("change", () => {
  persistQueueState();
  updateLiveView();
  errorBox.textContent = $("#run-wordpress-checks").checked
    ? "WordPress deep checks enabled for new uncached targets. This mode is slower."
    : "Fast mode enabled. WPProbe and the other WordPress deep checks will be skipped.";
});

function downloadTextFile(text, filename, type = "text/plain") {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], {type}));
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

function filteredArchiveParams() {
  const filters = selectedFilters("#archive-filter");
  return new URLSearchParams({
    filter: filters.join(",") || "all",
    server_query: $("#archive-server-query").value.trim(),
    class_id: activeArchiveClassId || "",
  });
}

$("#export-filtered-urls").addEventListener("click", () => {
  const urls = [...new Set(visibleScans().map(scan => scan.url))];
  if (!urls.length) {
    errorBox.textContent = "No URLs match the current result filters.";
    return;
  }
  downloadTextFile(`${urls.join("\n")}\n`, `reconline-filtered-urls-${new Date().toISOString().slice(0,10)}.txt`);
  errorBox.textContent = `Exported ${urls.length.toLocaleString()} filtered URL${urls.length === 1 ? "" : "s"}.`;
});

$("#export-archive-urls").addEventListener("click", async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    if (!activeArchiveClassId) throw new Error("Select a class before exporting URLs.");
    const response = await fetch(`/api/history/urls?${filteredArchiveParams()}`, {cache: "no-store"});
    if (!response.ok) throw new Error("The filtered URL export could not be generated.");
    const count = Number(response.headers.get("X-Result-Count") || 0);
    const text = await response.text();
    if (!count) throw new Error("No saved URLs match the current archive filters.");
    downloadTextFile(text, `reconline-archive-filtered-urls-${new Date().toISOString().slice(0,10)}.txt`);
    errorBox.textContent = `Exported all ${count.toLocaleString()} matching saved URL${count === 1 ? "" : "s"}.`;
  } catch (error) {
    errorBox.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$("#export-csv").addEventListener("click", () => {
  if (!reportData) return;
  const rows = [["URL","Lead ID","WordPress check status","Scan status","Risk score","Manual check","Server","Server name","Server version","Communication protocol","Observed protocols","Protocol compatibility","Proxy chain detected","Proxy chain evidence","Client connection reuse hint","Back-end protocol","Back-end connection reuse","HTTP/2 to HTTP/1 downgrade","Request body consumption","Parser agreement","CL.0/desync conclusion","CL.0/desync version matches","Desync version advisories and variants","Desync active validation","Server DoS affected","Server DoS review","Server DoS advisories","WordPress","Versions","Monitored version","Vulnerable plugins","Detected plugins","Searchsploit name matches","Searchsploit version-applicable matches","WAF","WAF providers","CDN","CDN providers","Wappalyzer edge matches","Edge confidence","WAF engine agreement","HSTS enabled","HTTP/3 compatible","HTTP/3 advertised","Missing security headers","DNS records"]];
  visibleScans().forEach(({url, lead_id: leadId, analysis: a}) => {
    const matches = exploitCounts(a);
    const surface = a.desync_surface || {};
    const desyncConclusion = a.desync_active_validation
      ? "active validation recorded"
      : a.desync_version_match_count
        ? "server version advisory match; required setup unverified; exploit validation not performed"
        : a.desync_review_count
          ? "safe prerequisites incomplete; configuration/staging review required; exploit validation not performed"
          : "required external protocols not compatible; exploit validation not performed";
    rows.push([
    url, leadId || "legacy", wordpressCheckStatus(a),
    a.scan_status || "legacy", a.risk_score, manualReviewStatus(a), a.server_banner || "", a.server_name || "", a.server_version || "",
    a.communication_protocol || "", (a.communication_protocols || []).join("; "), protocolCompatibilitySummary(a),
    surface.front_end_chain_detected === true, (surface.front_end_evidence || []).join("; "),
    surface.client_connection_reuse || "unknown", surface.backend_protocol || "unknown",
    surface.backend_connection_reuse || "unknown", surface.http2_to_http1_downgrade || "unknown",
    surface.request_body_consumption || "unknown", surface.parser_agreement || "unknown",
    desyncConclusion, a.desync_version_match_count || 0, desyncCsv(a),
    a.desync_active_validation ? "performed" : "not performed",
    a.server_dos_affected_count || 0, a.server_dos_review_count || 0, serverDosCsv(a),
    a.wordpress_detected, a.wordpress_versions.join("; "),
    affectedWordPressVersions(a).length > 0, a.vulnerable_plugins.map(p => `${p.name} ${p.version} (${p.searchsploit_vulnerable ? `${p.searchsploit_applicable_matches} applicable Searchsploit range match${p.searchsploit_applicable_matches === 1 ? "" : "es"}` : `<= ${p.vulnerable_through}`})`).join("; "),
    a.plugins_detected.map(p => `${p.name} ${p.version}`).join("; "),
    matches.nameMatches, matches.applicableMatches,
    a.waf_detected, (a.waf_providers || []).join("; "), a.cdn_detected,
    a.cdn_providers.join("; "), (a.wappalyzer_edge_matches || []).map(item => item.provider).join("; "),
    a.edge_confidence || "legacy", a.waf_engine_agreement || "legacy",
    a.hsts_enabled, a.http3_compatible || false, a.http3_advertised || false, a.missing_security_headers.join("; "), a.dns_records.join("; ")
  ]);});
  const csv = rows.map(row => row.map(value => `"${String(value).replaceAll('"', '""')}"`).join(",")).join("\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([csv], {type: "text/csv"}));
  const filters = selectedFilters("#result-filter");
  const suffix = filters.length ? filters.join("-") : "all-targets";
  link.download = `reconline-${suffix}-${new Date().toISOString().slice(0,10)}.csv`;
  link.click();
  URL.revokeObjectURL(link.href);
});

$("#export-affected-wp").addEventListener("click", () => {
  if (!reportData) return;
  const affectedDomains = visibleScans()
    .filter(({analysis: a}) => affectedWordPressVersions(a).length > 0)
    .map(({url}) => {
      const parsed = new URL(url);
      return parsed.hostname;
    });

  if (!affectedDomains.length) {
    errorBox.textContent = "No affected WordPress sites found in filtered results.";
    return;
  }

  const text = affectedDomains.join("\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], {type: "text/plain"}));
  link.download = `affected-wp-domains-${new Date().toISOString().slice(0,10)}.txt`;
  link.click();
  URL.revokeObjectURL(link.href);
});

$("#export-affected-wp-versions").addEventListener("click", () => {
  if (!reportData) return;
  const affectedUrls = visibleScans()
    .filter(({analysis: a}) => affectedWordPressVersions(a).length > 0)
    .map(({url}) => url);

  if (!affectedUrls.length) {
    errorBox.textContent = "No affected WordPress versions found in filtered results.";
    return;
  }

  const text = affectedUrls.join("\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], {type: "text/plain"}));
  link.download = `affected-wp-urls-${new Date().toISOString().slice(0,10)}.txt`;
  link.click();
  URL.revokeObjectURL(link.href);
});

$("#export-archive-csv").addEventListener("click", async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    if (!activeArchiveClassId) throw new Error("Select a class before exporting details.");
    const response = await fetch(`/api/history/export.csv?${filteredArchiveParams()}`, {cache: "no-store"});
    if (!response.ok) throw new Error("The filtered detailed export could not be generated.");
    const count = Number(response.headers.get("X-Result-Count") || 0);
    const csv = await response.text();
    if (!count) throw new Error("No archived reports match the current filters.");
    downloadTextFile(csv, `reconline-archive-filtered-details-${new Date().toISOString().slice(0,10)}.csv`, "text/csv");
    errorBox.textContent = `Exported detailed evidence for all ${count.toLocaleString()} matching saved target${count === 1 ? "" : "s"}.`;
  } catch (error) {
    errorBox.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$("#export-archive-affected-wp").addEventListener("click", () => {
  const affectedDomains = archiveTargets
    .filter(({analysis}) => affectedWordPressVersions(analysis || {}).length > 0)
    .map(({url}) => new URL(url).hostname);

  if (!affectedDomains.length) {
    errorBox.textContent = "No affected WordPress sites in filtered archive results.";
    return;
  }

  const text = affectedDomains.join("\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], {type: "text/plain"}));
  link.download = `affected-wp-domains-archive-${new Date().toISOString().slice(0,10)}.txt`;
  link.click();
  URL.revokeObjectURL(link.href);
});

$("#export-archive-affected-wp-versions").addEventListener("click", () => {
  const affectedUrls = archiveTargets
    .filter(({analysis}) => affectedWordPressVersions(analysis || {}).length > 0)
    .map(({url}) => url);

  if (!affectedUrls.length) {
    errorBox.textContent = "No affected WordPress versions in filtered archive results.";
    return;
  }

  const text = affectedUrls.join("\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], {type: "text/plain"}));
  link.download = `affected-wp-urls-archive-${new Date().toISOString().slice(0,10)}.txt`;
  link.click();
  URL.revokeObjectURL(link.href);
});

$("#new-scan").addEventListener("click", () => {
  urlsInput.focus();
  window.scrollTo({top: 0, behavior: "smooth"});
});
updateCount();
loadArchiveClasses().then(loadArchive).catch(error => {
  $("#archive-class-list").innerHTML = `<p class="archive-empty">${esc(error.message)}</p>`;
});
loadScanClasses()
  .then(restoreQueueState)
  .then(() => loadScanClasses())
  .catch(error => { errorBox.textContent = error.message; });
window.addEventListener("beforeunload", persistQueueState);
