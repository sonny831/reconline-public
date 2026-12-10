const $ = selector => document.querySelector(selector);
const MANUAL_REVIEW_STATUSES = new Set(["not_vulnerable", "unchecked", "vulnerable"]);
const ARCHIVE_PAGE_SIZE = 50;
let archiveTargets = [];
let archiveNextOffset = 0;
let archiveHasMore = false;
let archiveRequestSequence = 0;
let serverFilterTimer;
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
  const list = $("#archive-class-list");
  list.innerHTML = archiveClasses.map(item => `<button class="archive-class-card ${item.id === activeArchiveClassId ? "active" : ""}" type="button" data-class-id="${esc(item.id)}" aria-pressed="${item.id === activeArchiveClassId}"><strong>${esc(item.name)}</strong><b>${item.total.toLocaleString()}</b><span>${item.scanned.toLocaleString()} SCANNED · ${item.queued.toLocaleString()} QUEUED</span></button>`).join("");
}

async function loadArchiveClasses() {
  const response = await fetch("/api/classes", {cache: "no-store"});
  if (!response.ok) throw new Error("Website classes could not be loaded.");
  const data = await response.json();
  archiveClasses = data.classes || [];
  if (activeArchiveClassId && !archiveClasses.some(item => item.id === activeArchiveClassId)) {
    activeArchiveClassId = null;
  }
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

function protocolCompatibilitySummary(analysis) {
  const labels = {supported: "supported", not_supported: "not supported", not_confirmed: "not confirmed"};
  const entries = analysis.protocol_compatibility || [];
  return entries.length
    ? entries.map(item => `${item.protocol}: ${labels[item.status] || item.status}${item.negotiated ? ` (${item.negotiated})` : ""}`).join(" · ")
    : "Dedicated compatibility probes not stored";
}

function targetRow(target) {
  if (target.queue_status === "queued") {
    return `<article class="archive-target-row archive-queued-row" data-scroll-key="archive:${esc(target.url)}">
      <div><strong>${esc(target.url)}</strong><span class="archive-date">WAITING IN SCAN QUEUE</span></div>
      <span><b>—</b> RISK</span><span><b>—</b> UNSHIELDED</span><span><b>—</b> WORDPRESS</span><span><b>—</b> PLUGIN ALERTS</span>
      <div class="archive-findings"><span class="archive-queued">QUEUED · scan results are not available yet</span><label class="archive-class-control">CLASS<select class="archive-class-select" data-url="${esc(target.url)}" data-previous-class="${esc(target.class_id || "avail")}">${archiveClassOptions(target.class_id || "avail")}</select></label></div>
    </article>`;
  }
  const analysis = {
    wordpress_versions: [], target_version_matches: [], vulnerable_plugins: [], plugins_detected: [], themes_detected: [],
    missing_security_headers: [], cdn_providers: [], waf_detected: false, cdn_detected: false,
    waf_providers: [], wafw00f_providers: [], wappalyzer_technologies: [], wappalyzer_edge_matches: [], edge_detection_sources: [],
    edge_confidence: "legacy", edge_confidence_reason: "Saved before dual-engine checks.",
    server_banner: null, server_name: null, server_version: null,
    communication_protocol: null, communication_protocols: [],
    protocol_compatibility: [], protocol_compatibility_checked: false,
    server_dos_assessments: [], server_dos_affected_count: 0, server_dos_review_count: 0,
    desync_surface: {}, desync_assessments: [], desync_version_advisories: [],
    desync_version_match_count: 0, desync_review_count: 0,
    wordpress_detected: false, xmlrpc_accessible: false, unshielded: false, risk_score: 0, vulnerability_validated: false,
    ...(target.analysis || {})
  };
  const date = new Date(target.timestamp);
  const timestamp = Number.isNaN(date.getTime()) ? target.timestamp : date.toLocaleString([], {
    month: "short", day: "numeric", year: "numeric", hour: "numeric", minute: "2-digit"
  });
  const versions = analysis.wordpress_versions.length
    ? `WordPress ${analysis.wordpress_versions.map(version => `<span class="wp-version ${isAffectedWordPressVersion(version) ? "affected" : ""}">${esc(version)}</span>`).join(", ")}`
    : analysis.wordpress_detected ? "WordPress detected · version not exposed" : "No WordPress signal";
  const pluginAlerts = analysis.vulnerable_plugins.map(plugin => `${(plugin.matched_cves ?? plugin.cves)?.join(", ") || (plugin.searchsploit_vulnerable ? "Searchsploit version range" : "Plugin advisory")}: ${plugin.name} ${plugin.version}`).join(" · ");
  const plugins = pluginAlerts || (analysis.plugins_detected.length ? `Plugins: ${analysis.plugins_detected.map(plugin => `${plugin.name}${plugin.version ? ` ${plugin.version}` : " · version unknown"}`).join(", ")}` : "No plugin identified");
  const themes = analysis.themes_detected.length ? `Themes: ${analysis.themes_detected.map(theme => `${theme.name}${theme.version ? ` ${theme.version}` : ""}`).join(", ")}` : "No theme identified";
  const exploitSummary = exploitCounts(analysis);
  const scanStatus = analysis.scan_status || ((analysis.scan_usage?.tool_errors || 0) >= 3 ? "partial" : "complete");
  const toolIssues = (analysis.scan_usage?.errors || []).map(item => `${item.tool}: ${item.message}`).join(" · ");
  const archiveComponents = [...analysis.plugins_detected, ...analysis.themes_detected];
  const versionedComponents = archiveComponents.filter(item => item.version).length;
  const edgeProviders = [...new Set([...analysis.cdn_providers, ...analysis.waf_providers])];
  const edge = analysis.unshielded ? "No WAF or CDN detected" : [analysis.waf_detected && "WAF detected", analysis.cdn_detected && "CDN detected", edgeProviders.join(", ")].filter(Boolean).join(" · ");
  const headers = analysis.missing_security_headers.length ? `Missing: ${analysis.missing_security_headers.join(", ")}` : "Security headers complete";
  const reviewStatus = manualReviewStatus(analysis);
  const reviewLabel = {not_vulnerable: "Not vulnerable", unchecked: "Not checked", vulnerable: "Vulnerable"}[reviewStatus];
  const leadId = target.lead_id || "legacy";
  const wordpressPending = analysis.wordpress_checks_enabled === false;
  const wordpressStatus = wordpressCheckStatus(analysis);
  const alreadyQueued = wordpressQueueLeadIds.has(leadId);
  const queueControl = wordpressPending
    ? `<label class="archive-wp-queue-control"><input class="archive-wp-select" type="checkbox" value="${esc(leadId)}" ${alreadyQueued ? "checked disabled" : ""}>${alreadyQueued ? "WP CHECK QUEUED" : "SELECT FOR WP QUEUE"}</label>`
    : `<span class="archive-wp-complete">WP CHECK: ${esc(wordpressStatus.toUpperCase())}</span>`;
  return `<article class="archive-target-row" data-scroll-key="archive:${esc(target.url)}" data-manual-status="${reviewStatus}">
    <div><strong>${esc(target.url)}</strong><span class="archive-date">${esc(timestamp)} · LEAD ${esc(leadId)}</span></div>
    <span><b>${analysis.reachable === false ? "—" : `${analysis.risk_score}/100`}</b> RISK</span><span><b>${analysis.unshielded ? "YES" : "NO"}</b> UNSHIELDED</span>
    <span><b>${analysis.wordpress_detected ? "YES" : "NO"}</b> WORDPRESS</span><span><b>${analysis.vulnerable_plugins?.length || 0}</b> PLUGIN ALERTS</span>
    <div class="archive-findings"><span>Scan: ${scanStatus === "complete" ? "complete" : scanStatus === "unreachable" ? "target unreachable" : "partial result"}</span><span>WordPress deep check: ${esc(wordpressStatus.replaceAll("_", " ").toUpperCase())}</span>${queueControl}${toolIssues ? `<span>Tool errors: ${esc(toolIssues)}</span>` : ""}<span>Server: ${analysis.server_banner ? `${esc(analysis.server_name || analysis.server_banner)}${analysis.server_version ? ` ${esc(analysis.server_version)}` : " · version unknown"}` : "not exposed"}</span><span>Protocol: ${esc(analysis.communication_protocol || "not recorded")}</span><span>Compatibility: ${esc(protocolCompatibilitySummary(analysis))}</span>${archiveDosBadges(analysis)}${archiveDesyncBadges(analysis)}<span>${versions}</span><span>Component versions: ${versionedComponents}/${archiveComponents.length} verified${analysis.component_version_usage?.executed ? ` · ${analysis.component_version_usage.executed} targeted lookups` : ""}</span><span>${esc(edge)}</span><span>Edge confidence: ${esc(String(analysis.edge_confidence).replaceAll("_", " "))}</span>${analysis.wappalyzer_edge_matches.length ? `<span>Wappalyzer: ${esc(analysis.wappalyzer_edge_matches.map(item => item.provider).join(", "))}</span>` : ""}${analysis.wafw00f_providers.length ? `<span>wafw00f: ${esc(analysis.wafw00f_providers.join(", "))}</span>` : ""}<span>${esc(plugins)}</span><span>${esc(themes)}</span><span class="${exploitSummary.applicableMatches ? "archive-vulnerable" : ""}">Searchsploit: ${exploitSummary.nameMatches} name match${exploitSummary.nameMatches === 1 ? "" : "es"} · ${exploitSummary.versionQueryMatches} exact detected-version · ${exploitSummary.applicableMatches} version-applicable</span><span>${analysis.xmlrpc_accessible ? "XML-RPC accessible" : "XML-RPC not detected"}</span><span>${esc(headers)}</span><span class="manual-status ${reviewStatus}">Manual: ${reviewLabel}</span><label class="archive-class-control">CLASS<select class="archive-class-select" data-url="${esc(target.url)}" data-previous-class="${esc(target.class_id || "avail")}">${archiveClassOptions(target.class_id || "avail")}</select></label><label class="archive-manual-control">MANUAL CHECK<select class="archive-manual-status" data-url="${esc(target.url)}" data-previous-status="${reviewStatus}"><option value="not_vulnerable" ${reviewStatus === "not_vulnerable" ? "selected" : ""}>NOT VULNERABLE</option><option value="unchecked" ${reviewStatus === "unchecked" ? "selected" : ""}>NOT CHECKED</option><option value="vulnerable" ${reviewStatus === "vulnerable" ? "selected" : ""}>VULNERABLE</option></select></label></div>
  </article>`;
}

async function loadArchive({append = false} = {}) {
  const output = $("#archive-results");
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
    const filters = selectedFilters();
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
    $("#archive-copy").textContent = storage.recovery_required
      ? "ARCHIVE RECOVERY REQUIRED · new scans are blocked to preserve recoverable data."
      : `${archiveTargets.length.toLocaleString()} loaded of ${data.filtered_total.toLocaleString()} matching websites in ${activeClass?.name || "this class"} · ${health.queued || 0} queued · ${health.complete || 0} complete · ${health.partial || 0} partial · ${health.unreachable || 0} unreachable · ${health.legacy || 0} legacy${storage.using_backup ? " · restored from last-good backup" : ""}.`;
    const viewport = captureViewportAnchor();
    if (append) {
      output.querySelector(".archive-inventory")?.insertAdjacentHTML("beforeend", targets.map(targetRow).join(""));
    } else {
      output.innerHTML = targets.length ? `<div class="archive-inventory">${targets.map(targetRow).join("")}</div>` : `<p class="archive-empty">${storage.recovery_required ? "The archive file is empty or corrupt. Recovery is required before scanning can resume." : "No saved targets match this filter."}</p>`;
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
    $("#archive-copy").textContent = "Saved reports could not be loaded.";
    $("#archive-filter-count").textContent = "— CLIENTS";
    if (!append) output.innerHTML = `<p class="archive-empty">Archive unavailable.</p>`;
  } finally {
    if (requestId === archiveRequestSequence) loadMore.disabled = false;
  }
}

function selectedFilters() {
  return [...document.querySelectorAll("#archive-filter input:checked")].map(input => input.value);
}

function downloadTextFile(text, filename, type = "text/plain") {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], {type}));
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

async function refreshWordpressQueue() {
  const response = await fetch("/api/wordpress-queue", {cache: "no-store"});
  if (!response.ok) throw new Error("The WordPress queue is unavailable.");
  const data = await response.json();
  wordpressQueueLeadIds = new Set((data.pending || []).map(item => item.lead_id));
  $("#wp-queue-count").textContent = String(data.count || 0);
  return data;
}

$("#export-archive-urls").addEventListener("click", async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    if (!activeArchiveClassId) throw new Error("Select a class before exporting URLs.");
    const filters = selectedFilters();
    const params = new URLSearchParams({
      filter: filters.join(",") || "all",
      server_query: $("#archive-server-query").value.trim(),
      class_id: activeArchiveClassId,
    });
    const response = await fetch(`/api/history/urls?${params}`, {cache: "no-store"});
    if (!response.ok) throw new Error("The filtered URL export could not be generated.");
    const count = Number(response.headers.get("X-Result-Count") || 0);
    const text = await response.text();
    if (!count) throw new Error("No saved URLs match the current archive filters.");
    downloadTextFile(text, `reconline-archive-filtered-urls-${new Date().toISOString().slice(0,10)}.txt`);
    $("#archive-copy").textContent = `Exported all ${count.toLocaleString()} matching saved URL${count === 1 ? "" : "s"}.`;
  } catch (error) {
    $("#archive-copy").textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

$("#export-archive-csv").addEventListener("click", async event => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    if (!activeArchiveClassId) throw new Error("Select a class before exporting details.");
    const filters = selectedFilters();
    const params = new URLSearchParams({
      filter: filters.join(",") || "all",
      server_query: $("#archive-server-query").value.trim(),
      class_id: activeArchiveClassId,
    });
    const response = await fetch(`/api/history/export.csv?${params}`, {cache: "no-store"});
    if (!response.ok) throw new Error("The filtered detailed export could not be generated.");
    const count = Number(response.headers.get("X-Result-Count") || 0);
    const csv = await response.text();
    if (!count) throw new Error("No saved targets match the current archive filters.");
    downloadTextFile(csv, `reconline-archive-filtered-details-${new Date().toISOString().slice(0,10)}.csv`, "text/csv");
    $("#archive-copy").textContent = `Exported detailed evidence for all ${count.toLocaleString()} matching saved target${count === 1 ? "" : "s"}.`;
  } catch (error) {
    $("#archive-copy").textContent = error.message;
  } finally {
    button.disabled = false;
  }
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
    $("#archive-copy").textContent = error.message;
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
    $("#archive-copy").textContent = "Select at least one lead whose WordPress check has not run.";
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
    $("#archive-copy").textContent = `Added ${data.added.length.toLocaleString()} lead${data.added.length === 1 ? "" : "s"} to the durable WordPress queue.`;
    await loadArchive();
  } catch (error) {
    $("#archive-copy").textContent = error.message;
  } finally {
    event.currentTarget.disabled = false;
  }
});

$("#run-wp-queue").addEventListener("click", async event => {
  if (wordpressQueueRunning) return;
  if (!$("#wp-authorized").checked) {
    $("#archive-copy").textContent = "Confirm authorization before running queued checks.";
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
      $("#archive-copy").textContent = `Completed lead ${data.lead_id} · ${data.count} remaining.`;
    }
    await loadArchive();
    $("#archive-copy").textContent = `WordPress queue complete · ${completed.toLocaleString()} lead${completed === 1 ? "" : "s"} upgraded.`;
  } catch (error) {
    $("#archive-copy").textContent = error.message;
    await refreshWordpressQueue().catch(() => {});
  } finally {
    wordpressQueueRunning = false;
    button.disabled = false;
    button.innerHTML = `RUN WP QUEUE · <span id="wp-queue-count">${wordpressQueueLeadIds.size}</span>`;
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
      $("#archive-copy").textContent = error.message;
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
    const response = await fetch("/api/history/validation", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify({url: select.dataset.url, status: select.value})
    });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "Could not save the manual website check.");
    select.dataset.previousStatus = select.value;
    await loadArchive();
  } catch (error) {
    select.value = previousStatus;
    $("#archive-copy").textContent = error.message;
  } finally {
    select.disabled = false;
  }
});
loadArchiveClasses().then(loadArchive).catch(error => {
  $("#archive-class-list").innerHTML = `<p class="archive-empty">${esc(error.message)}</p>`;
});
