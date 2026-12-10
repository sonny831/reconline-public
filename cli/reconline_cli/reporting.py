"""Human-readable feature reports; structured exports retain all engine evidence."""
from __future__ import annotations

import re


def clean(value) -> str:
    return re.sub(r'[\x00-\x1f\x7f-\x9f]', ' ', str(value))


def joined(values, default='none detected'):
    return ', '.join(clean(value) for value in (values or [])) or default


def feature(analysis, key, *, checked=True):
    if not checked:
        return 'not checked'
    return 'detected' if analysis.get(key) else 'not detected'


def text_report(scan: dict, verbose=False) -> str:
    a = scan.get('analysis') or {}
    if scan.get('error'):
        return f"\n{clean(scan['url'])}\n  ERROR: {clean(scan['error'])}\n"
    lines = [
        '', clean(scan['url']),
        f"  Scan: {a.get('scan_status', 'unknown')} | Reachable: {a.get('reachable', False)} | Score: {a.get('risk_score', 0)}/100",
        f"  Server: {clean(a.get('server_banner') or a.get('server_name') or 'unknown')}",
        f"  Technologies: {joined(a.get('wappalyzer_technologies'))}",
        f"  CDN: {joined(a.get('cdn_providers'), 'none detected / incomplete' if not a.get('edge_checked') else 'none detected')}",
        f"  WAF: {joined(a.get('waf_providers'), 'none detected / incomplete' if not a.get('edge_checked') else 'none detected')}",
        f"  Edge confidence: {clean(a.get('edge_confidence_reason', 'unknown'))}",
        f"  Observed protocols: {joined(a.get('communication_protocols'), 'unknown')}",
    ]
    for item in a.get('protocol_compatibility') or []:
        lines.append(f"    {clean(item.get('protocol'))}: {clean(item.get('status'))} ({clean(item.get('detail') or item.get('negotiated') or 'no detail')})")
    checked = a.get('security_headers_checked', False)
    lines += [
        f"  Missing security headers: {joined(a.get('missing_security_headers'), 'none' if checked else 'not checked')}",
        f"  HSTS: {feature(a, 'hsts_enabled', checked=checked)}",
        f"  HTTP/3 advertised: {feature(a, 'http3_advertised', checked=checked)}",
        f"  DNS A: {joined(a.get('dns_records'), 'none returned / check unavailable')}",
        f"  robots.txt: {feature(a, 'robots_found', checked=bool(scan.get('results', {}).get('robots', {}).get('ok')))}",
        f"  WordPress: {feature(a, 'wordpress_detected')} | deep checks: {clean(a.get('wordpress_check_status', 'not_run'))}",
    ]
    surface = a.get('desync_surface') or {}
    lines.insert(7, f"  Proxy chain evidence: {joined(surface.get('front_end_evidence'), 'none observed / back end unverified')}")
    if a.get('wordpress_checks_enabled'):
        lines += [
            f"    Core versions: {joined(a.get('wordpress_versions'), 'unknown')}",
            f"    Monitored version ranges: {joined(a.get('target_version_matches'), 'no confirmed match')}",
            f"    XML-RPC: {feature(a, 'xmlrpc_accessible', checked=bool(scan.get('results', {}).get('xmlrpc', {}).get('ok')))}",
            f"    Direct-origin checker: {clean((a.get('wordpress_version_check') or {}).get('summary', 'not run'))}",
        ]
        for key, label in (('plugins_detected', 'Plugins'), ('themes_detected', 'Themes')):
            items = a.get(key) or []
            lines.append(f"    {label}: {len(items)} detected")
            for item in items:
                state = ' | affected version match' if item.get('vulnerable') else ' | review required' if item.get('potential') else ''
                cves = item.get('matched_cves') or item.get('cves') or []
                lines.append(f"      {clean(item.get('name') or item.get('slug'))} {clean(item.get('version') or '(version unknown)')}{state}" + (f" | {joined(cves)}" if cves else ''))
        usage = a.get('component_version_usage') or {}
        lines.append(f"    Component versions: {usage.get('versioned', 0)} known, {usage.get('unknown', 0)} unknown; {usage.get('skipped', 0)} lookups skipped")
        for key, label in (('plugin_exploits', 'plugin'), ('theme_exploits', 'theme')):
            for slug, item in (a.get(key) or {}).items():
                lines.append(f"    Searchsploit {label} {clean(slug)}: {item.get('name_matches', item.get('count', 0))} name hits; {item.get('applicable_matches', 0)} version-applicable hits")
                if verbose:
                    for hit in item.get('evaluated_exploits') or item.get('exploits') or []:
                        lines.append(f"      EDB-{clean(hit.get('edb_id', '?'))}: {clean(hit.get('title'))} | version applies: {hit.get('version_applicable', 'unknown')}")
        search_usage = a.get('searchsploit_usage') or {}
        lines.append(f"    Searchsploit: {search_usage.get('executed', 0)} searches; {search_usage.get('errors', 0)} errors; {search_usage.get('skipped', 0)} skipped")
    lines.append(f"  Server DoS advisory correlation (catalog {clean(a.get('server_dos_catalog_version', 'unknown'))}):")
    advisories = a.get('server_dos_assessments') or []
    for item in advisories:
        lines.append(f"    {clean(item.get('cve') or item.get('name'))}: {clean(item.get('status'))} | {clean(item.get('reason') or item.get('name'))}")
    if not advisories:
        lines.append('    No matching evidence; unknown versions remain unverified.')
    lines.append('  Request desync prerequisites (active validation not performed):')
    for item in a.get('desync_assessments') or []:
        lines.append(f"    {clean(item.get('name'))}: {clean(item.get('status'))}")
        if verbose:
            for evidence in item.get('requirement_evidence') or []:
                lines.append(f"      [{clean(evidence.get('status'))}] {clean(evidence.get('requirement'))}: {clean(evidence.get('evidence'))}")
    for item in a.get('desync_version_advisories') or []:
        lines.append(f"    Advisory {clean(item.get('cve') or item.get('name'))}: {clean(item.get('status'))}; setup unverified")
    usage = a.get('scan_usage') or {}
    lines.append(f"  Checks: {usage.get('tools_succeeded', 0)}/{usage.get('tools_run', 0)} succeeded; {usage.get('tool_errors', 0)} errors; {usage.get('duration', 0)}s")
    for error in usage.get('errors') or []:
        lines.append(f"    {clean(error.get('tool'))}: {clean(error.get('message'))}")
    for error in scan.get('cli_errors') or []:
        lines.append(f"    {clean(error)}")
    if verbose:
        for name, result in (scan.get('results') or {}).items():
            lines.append(f"  Evidence [{clean(name)}]:")
            lines.extend('    ' + clean(line) for line in result.get('output', '').splitlines())
    return '\n'.join(lines) + '\n'
