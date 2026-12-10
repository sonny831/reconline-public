import csv
import io
import json
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch

import app as scanner_app
from app import analyze, find_verified_wordpress_versions, find_wordpress_versions, normalize_url


class ScannerTests(unittest.TestCase):
    def test_normalizes_bare_domain(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com/")

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            normalize_url("file:///etc/passwd")

    def test_finds_and_sorts_versions(self):
        output = "WordPress version 7.0.1 identified; generator: WordPress 6.9.4"
        self.assertEqual(find_wordpress_versions(output), ["6.9.4", "7.0.1"])

    def test_ignores_unrelated_version_numbers(self):
        output = "0.0, 1.0.0, 1.74.1, 28.0, package version 46.359"
        self.assertEqual(find_wordpress_versions(output), [])

    def test_collects_only_wordpress_version_sources(self):
        results = {
            "wordpress": {"output": "[+] WordPress version 6.9.5 identified"},
            "wordpress_readme": {"output": "<h1>WordPress</h1> Version 6.9.5"},
            "wordpress_feed": {"output": "<generator>https://wordpress.org/?v=6.9.5</generator>"},
            "httpx": {"output": "nginx 1.74.1"},
        }
        self.assertEqual(find_verified_wordpress_versions(results), ["6.9.5"])

    def test_does_not_treat_homepage_asset_versions_as_core_versions(self):
        results = {
            "wordpress_homepage": {"output": '<script src="/wp-includes/js/build/block-editor.js?ver=0.13.11"></script>'},
            "technology": {"output": "WordPress 6.3.8"},
        }
        self.assertEqual(find_verified_wordpress_versions(results), [])

    def test_uses_opml_and_matching_canonical_assets_for_core_version(self):
        opml_results = {"wordpress_opml": {"output": '<!-- generator="WordPress/6.9.4" -->'}}
        self.assertEqual(find_verified_wordpress_versions(opml_results), ["6.9.4"])
        asset_results = {"wordpress_homepage": {"output": (
            '<script src="/wp-includes/js/wp-emoji-release.min.js?ver=6.9.4"></script>'
            '<link href="/wp-includes/css/dashicons.min.css?ver=6.9.4">'
        )}}
        self.assertEqual(find_verified_wordpress_versions(asset_results), ["6.9.4"])

    def test_accepts_only_wpscan_explicit_core_version_finding(self):
        results = {
            "wordpress": {"output": "[+] WordPress version 6.9.4 identified\n[+] Plugin package 1.10.2"},
        }
        self.assertEqual(find_verified_wordpress_versions(results), ["6.9.4"])

    def test_reads_core_and_components_from_wpscan_json(self):
        results = {"wordpress": {"output": json.dumps({
            "version": {"number": "6.9.4", "confidence": 100},
            "plugins": {"sample-plugin": {"version": {"number": "2.4.1"}}},
            "main_theme": {"slug": "sample-theme", "version": {"number": "1.8.0"}},
        })}}
        self.assertEqual(find_verified_wordpress_versions(results), ["6.9.4"])
        plugins, themes = scanner_app.find_wpscan_components(results)
        self.assertEqual(plugins[0]["name"], "Sample Plugin")
        self.assertEqual(plugins[0]["version"], "2.4.1")
        self.assertEqual(themes[0]["version"], "1.8.0")

    def test_resolves_every_detected_component_from_installed_files(self):
        homepage = """
        /wp-content/plugins/google-site-kit/dist/app.js
        /wp-content/plugins/elementskit-lite/widgets.css
        /wp-content/plugins/metform/public.js
        /wp-content/plugins/elementor-pro/assets/pro.js
        /wp-content/plugins/chaty/js/chaty.js
        /wp-content/themes/hello-elementor/assets/theme.css
        """
        results = {
            "wordpress_homepage": {"output": homepage},
            "component_plugin_google-site-kit": {"ok": True, "output": "=== Site Kit by Google ===\nStable tag: 1.152.1"},
            "component_plugin_elementskit-lite": {"ok": True, "output": "=== ElementsKit Lite ===\nStable tag: 3.7.2"},
            "component_plugin_metform": {"ok": True, "output": "=== MetForm ===\nStable tag: 4.1.0"},
            "component_plugin_elementor-pro": {"ok": True, "output": "=== Elementor Pro ===\nStable tag: 3.30.0"},
            "component_plugin_chaty": {"ok": True, "output": "=== Chaty ===\nStable tag: 3.3.5"},
            "component_theme_hello-elementor": {"ok": True, "output": "Theme Name: Hello Elementor\nVersion: 3.4.4"},
        }
        plugins, themes = scanner_app.find_wpscan_components(results)
        self.assertEqual({item["slug"]: item["version"] for item in plugins}, {
            "google-site-kit": "1.152.1", "elementskit-lite": "3.7.2", "metform": "4.1.0",
            "elementor-pro": "3.30.0", "chaty": "3.3.5",
        })
        self.assertEqual(themes[0]["version"], "3.4.4")
        self.assertEqual(next(item for item in plugins if item["slug"] == "google-site-kit")["name"], "Site Kit by Google")

    def test_component_asset_version_requires_two_assets_to_agree(self):
        one_asset = {"wordpress_homepage": {"output": (
            '/wp-content/plugins/sample/assets/app.js?ver=4.2.1'
        )}}
        plugins, _ = scanner_app.find_wpscan_components(one_asset)
        self.assertIsNone(plugins[0]["version"])
        self.assertEqual(plugins[0]["version_candidates"], [{"version": "4.2.1", "asset_count": 1}])

        two_assets = {"wordpress_homepage": {"output": (
            '/wp-content/plugins/sample/assets/app.js?ver=4.2.1 '
            '/wp-content/plugins/sample/assets/app.css?ver=4.2.1'
        )}}
        plugins, _ = scanner_app.find_wpscan_components(two_assets)
        self.assertEqual(plugins[0]["version"], "4.2.1")
        self.assertEqual(plugins[0]["version_evidence"], "2 homepage assets agree")

    def test_component_versions_support_four_numeric_parts(self):
        self.assertEqual(
            scanner_app.parse_component_probe_version("plugin", "=== Security Plugin ===\nStable tag: 9.1.1.1"),
            "9.1.1.1",
        )

    def test_unknown_components_receive_targeted_version_probes(self):
        results = {"wordpress_homepage": {"output": (
            '/wp-content/plugins/example/assets/app.js '
            '/wp-content/themes/example-theme/assets/theme.css'
        )}}

        def fake_probe(kind, slug, _url):
            output = "=== Example ===\nStable tag: 2.4.0" if kind == "plugin" else "Theme Name: Example Theme\nVersion: 1.8.0"
            return {"name": f"component_{kind}_{slug}", "ok": True, "exit_code": 0, "error": None,
                    "expected_miss": False, "duration": 0.01, "output": output,
                    "component_kind": kind, "component_slug": slug}

        with patch.object(scanner_app, "run_component_version_probe", side_effect=fake_probe) as probe:
            usage = scanner_app.probe_missing_component_versions(results, "https://example.com/")
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(usage["detected"], 2)
        self.assertEqual(usage["versioned"], 2)
        self.assertEqual(usage["unknown"], 0)

    def test_cached_report_gets_component_only_enrichment(self):
        scan = {"url": "https://example.com/", "cached": True, "results": {}, "analysis": {
            "analysis_version": 6,
            "plugins_detected": [{"slug": "sample-plugin", "name": "Sample Plugin", "version": None,
                                  "source": "homepage asset", "vulnerable": False}],
            "themes_detected": [],
        }}
        probe_result = {
            "name": "component_plugin_sample-plugin", "ok": True, "expected_miss": False,
            "output": "=== Sample Plugin ===\nStable tag: 2.6.0", "component_kind": "plugin",
            "component_slug": "sample-plugin", "duration": 0.01,
        }
        exploit_result = {"plugins": {}, "themes": {}, "usage": {"requested": 0, "executed": 0, "errors": 0}}
        with patch.object(scanner_app, "run_component_version_probe", return_value=probe_result) as probe, \
             patch.object(scanner_app, "search_exploits_for_plugins_and_themes", return_value=exploit_result), \
             patch.object(scanner_app, "persist_cached_analysis") as persist:
            enriched = scanner_app.enrich_cached_component_versions(scan)
        probe.assert_called_once_with("plugin", "sample-plugin", "https://example.com/")
        persist.assert_called_once()
        self.assertEqual(enriched["analysis"]["plugins_detected"][0]["version"], "2.6.0")
        self.assertEqual(enriched["analysis"]["analysis_version"], scanner_app.ANALYSIS_VERSION)
        self.assertTrue(enriched["component_enriched"])

    def test_wpscan_json_parser_ignores_a_trailing_warning(self):
        output = '{"version":{"number":"6.9.4"}}\nA non-JSON diagnostic followed the report.'
        self.assertEqual(scanner_app.parse_wpscan_json(output)["version"]["number"], "6.9.4")

    def test_wpprobe_runner_reads_complete_json_report_and_removes_temporary_file(self):
        payload = json.dumps([{"url": "https://example.com/", "padding": "x" * 45_000, "plugins": {
            "clean-plugin": [{"version": "1.2.3"}],
        }}])
        captured = {}

        def fake_run(command, **_kwargs):
            captured["command"] = command
            output_path = Path(command[command.index("--output") + 1])
            captured["output_path"] = output_path
            output_path.write_text(payload, encoding="utf-8")
            return scanner_app.subprocess.CompletedProcess(args=command, returncode=0, stdout="progress", stderr="")

        with patch.object(scanner_app.subprocess, "run", side_effect=fake_run):
            result = scanner_app.run_tool("wordpress", "https://example.com/")
        self.assertTrue(result["ok"])
        self.assertIsNone(result["error"])
        self.assertEqual(result["output"], payload)
        self.assertEqual(captured["command"][:3], [scanner_app.WPPROBE, "scan", "--url"])
        self.assertFalse(captured["output_path"].exists())
        self.assertIn("<temporary-wpprobe-output.json>", result["command"])

    def test_wpprobe_lists_every_found_plugin_and_uses_its_vulnerabilities(self):
        output = json.dumps([{
            "url": "https://example.com/",
            "plugins": {
                "clean-plugin": [{"version": "1.2.3"}],
                "vulnerable-plugin": [{
                    "version": "2.0.0",
                    "severities": [{"high": [{
                        "auth_type": "Unauth",
                        "vulnerabilities": [{
                            "cve": "CVE-2026-1234",
                            "cve_link": "https://www.cve.org/CVERecord?id=CVE-2026-1234",
                            "title": "Example issue",
                            "cvss_score": 8.8,
                            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }],
                    }]}],
                }],
                "version-hidden": [{"version": ""}],
            },
            "themes": {"sample-theme": [{"version": "4.5.6"}]},
        }])
        results = {"wordpress": {"ok": True, "output": output}}
        plugins, themes = scanner_app.find_wpscan_components(results)
        self.assertEqual({item["slug"] for item in plugins}, {
            "clean-plugin", "vulnerable-plugin", "version-hidden",
        })
        self.assertEqual(themes[0]["slug"], "sample-theme")
        vulnerable = next(item for item in plugins if item["slug"] == "vulnerable-plugin")
        self.assertEqual(vulnerable["matched_cves"], ["CVE-2026-1234"])
        self.assertEqual(vulnerable["wpprobe_vulnerabilities"][0]["severity"], "high")

        with patch.object(scanner_app, "search_exploits_for_plugins_and_themes", return_value={
            "plugins": {}, "themes": {}, "usage": {
                "requested": 0, "executed": 0, "skipped": 0, "components_checked": 0,
                "workers": 0, "duration": 0, "errors": 0,
            },
        }):
            report = scanner_app.analyze(results)
        self.assertEqual(len(report["plugins_detected"]), 3)
        self.assertEqual(report["vulnerable_plugins"][0]["slug"], "vulnerable-plugin")

    def test_optional_404_is_not_an_operational_failure(self):
        completed = scanner_app.subprocess.CompletedProcess(args=[], returncode=22, stdout="", stderr="404")
        with patch.object(scanner_app.subprocess, "run", return_value=completed):
            result = scanner_app.run_tool("robots", "https://example.com/")
        self.assertFalse(result["ok"])
        self.assertTrue(result["expected_miss"])

    def test_bounded_homepage_body_is_usable_when_curl_hits_the_size_cap(self):
        completed = scanner_app.subprocess.CompletedProcess(
            args=[], returncode=63,
            stdout='<script src="/wp-content/plugins/example/app.js"></script>',
            stderr="curl: (63) Exceeded the maximum allowed file size",
        )
        with patch.object(scanner_app.subprocess, "run", return_value=completed):
            result = scanner_app.run_tool("wordpress_homepage", "https://example.com/")
        self.assertTrue(result["ok"])
        self.assertIsNone(result["error"])

    def test_unconfirmed_protocol_probe_is_not_a_scan_failure(self):
        completed = scanner_app.subprocess.CompletedProcess(
            args=[], returncode=7, stdout="", stderr="HTTP/3 connection was not established"
        )
        with patch.object(scanner_app.subprocess, "run", return_value=completed):
            result = scanner_app.run_tool("protocol_http3", "https://example.com/")
        self.assertFalse(result["ok"])
        self.assertTrue(result["expected_miss"])

    def test_flags_only_plugin_versions_within_the_advisory_range(self):
        results = {
            "headers": {"output": ""}, "httpx": {"output": ""}, "waf": {"output": "No WAF detected"},
            "wordpress": {"output": ""}, "technology": {"output": ""}, "dns": {"output": ""}, "robots": {"output": ""},
            "plugin_kubio": {"output": "=== Kubio ===\nStable tag: 2.5.1"},
            "plugin_depicter": {"output": "=== Depicter ===\nStable tag: 3.6.2"},
        }
        report = analyze(results)
        self.assertEqual(len(report["plugins_detected"]), 2)
        self.assertEqual(report["vulnerable_plugins"][0]["name"], "Kubio AI Page Builder")
        self.assertEqual(report["vulnerable_plugins"][0]["version"], "2.5.1")

    def test_cve_range_and_xmlrpc_accessibility(self):
        results = {
            "headers": {"output": ""}, "httpx": {"output": ""}, "waf": {"output": "No WAF detected"},
            "wordpress": {"output": ""}, "technology": {"output": ""}, "dns": {"output": ""}, "robots": {"output": ""},
            "plugin_really-simple-ssl": {"output": "Stable tag: 9.1.1.1"},
            "plugin_elementor": {"output": "Stable tag: 3.2.9"},
            "xmlrpc": {"output": "<?xml version='1.0'?><methodResponse><params /></methodResponse>"},
        }
        report = analyze(results)
        self.assertEqual(
            [item["matched_cves"] for item in report["vulnerable_plugins"] if item.get("matched_cves")],
            [["CVE-2024-10924"]],
        )
        self.assertTrue(next(item for item in report["plugins_detected"] if item["slug"] == "elementor")["searchsploit_vulnerable"])
        self.assertTrue(report["xmlrpc_accessible"])

    def test_uses_local_version_checker_only_without_a_cdn(self):
        base_results = {
            "headers": {"output": ""}, "httpx": {"output": ""}, "waf": {"output": "No WAF detected"},
            "wordpress": {"output": ""}, "technology": {"output": ""}, "dns": {"output": ""}, "robots": {"output": ""},
        }
        checker_result = {"used": True, "wordpress_detected": True, "versions": ["6.9.4"], "affected": True, "summary": "ok"}
        with patch.object(scanner_app, "run_local_version_check", return_value=checker_result) as checker:
            report = scanner_app.analyze(base_results, "https://example.com/")
        checker.assert_called_once()
        self.assertEqual(report["wordpress_versions"], ["6.9.4"])
        cdn_results = {**base_results, "headers": {"output": "server: cloudflare"}}
        with patch.object(scanner_app, "run_local_version_check") as checker:
            report = scanner_app.analyze(cdn_results, "https://example.com/")
        checker.assert_not_called()
        self.assertFalse(report["wordpress_version_check"]["used"])

    def test_httpx_uses_wappalyzer_json_and_cdn_probes(self):
        command = scanner_app.TOOLS["httpx"]("https://example.com/")
        self.assertTrue(command[0].endswith("httpx-toolkit"))
        for flag in ("-tech-detect", "-cdn", "-http2", "-json", "-no-color", "-no-fallback-scheme"):
            self.assertIn(flag, command)

    def test_records_final_server_banner_version_and_http_protocol(self):
        headers = (
            "HTTP/1.1 301 Moved Permanently\nServer: nginx/1.22.1\n\n"
            "HTTP/2 200\nServer: Apache/2.4.58 (Ubuntu)\n"
        )
        server = scanner_app.detect_server_identity(headers, "")
        protocol = scanner_app.detect_communication_protocol(headers, "")
        self.assertEqual(server["server_banner"], "Apache/2.4.58 (Ubuntu)")
        self.assertEqual(server["server_name"], "Apache")
        self.assertEqual(server["server_version"], "2.4.58")
        self.assertEqual(protocol["communication_protocol"], "HTTP/2")
        self.assertEqual(protocol["communication_protocols"], ["HTTP/1.1", "HTTP/2"])

    def test_uses_httpx_server_version_and_http2_probe_as_fallback(self):
        output = json.dumps({"webserver": "nginx/1.26.3", "tech": ["Nginx:1.26.3"], "http2": True})
        server = scanner_app.detect_server_identity("", output)
        protocol = scanner_app.detect_communication_protocol("", output)
        self.assertEqual(server["server_name"], "nginx")
        self.assertEqual(server["server_version"], "1.26.3")
        self.assertEqual(protocol["communication_protocol"], "HTTP/2")

    def test_dedicated_protocol_probes_record_supported_negative_and_unknown(self):
        protocol = scanner_app.detect_communication_protocol("", "", {
            "protocol_http1": {"ok": True, "output": "RECONLINE_HTTP_VERSION=1.1"},
            "protocol_http2": {"ok": True, "output": "RECONLINE_HTTP_VERSION=1.1"},
            "protocol_http3": {"ok": False, "error": "QUIC connection was not established", "output": ""},
        })
        compatibility = {item["family"]: item for item in protocol["protocol_compatibility"]}
        self.assertTrue(compatibility["HTTP/1"]["supported"])
        self.assertFalse(compatibility["HTTP/2"]["supported"])
        self.assertIsNone(compatibility["HTTP/3"]["supported"])
        self.assertEqual(compatibility["HTTP/2"]["negotiated"], "HTTP/1.1")
        self.assertTrue(protocol["protocol_compatibility_checked"])

    def test_protocol_probe_commands_force_each_http_family(self):
        expected = {
            "protocol_http1": "--http1.1",
            "protocol_http2": "--http2",
            "protocol_http3": "--http3-only",
        }
        for tool, flag in expected.items():
            with self.subTest(tool=tool):
                command = scanner_app.TOOLS[tool]("https://example.com/")
                self.assertIn(flag, command)
                self.assertIn("--head", command)
                self.assertIn("--write-out", command)

    def test_server_dos_requires_affected_version_and_observed_protocol(self):
        affected = scanner_app.assess_server_dos({
            "server_name": "Apache", "server_version": "2.4.67",
            "communication_protocols": ["HTTP/2"],
        })
        bomb = next(item for item in affected if item["key"] == "http2-bomb-apache")
        self.assertEqual(bomb["status"], "affected")
        self.assertEqual(bomb["cve"], "CVE-2026-49975")
        self.assertTrue(bomb["passive_only"])

        fixed = scanner_app.assess_server_dos({
            "server_name": "Apache", "server_version": "2.4.68",
            "communication_protocols": ["HTTP/2"],
        })
        self.assertEqual(
            next(item for item in fixed if item["key"] == "http2-bomb-apache")["status"],
            "not_affected",
        )

        protocol_missing = scanner_app.assess_server_dos({
            "server_name": "Apache", "server_version": "2.4.67",
            "communication_protocols": ["HTTP/1.1"],
            "protocol_compatibility": [{
                "protocol": "HTTP/2", "family": "HTTP/2", "supported": False,
            }],
        })
        self.assertEqual(
            next(item for item in protocol_missing if item["key"] == "http2-bomb-apache")["status"],
            "not_exposed",
        )

        untested_protocol = scanner_app.assess_server_dos({
            "server_name": "Apache", "server_version": "2.4.67",
            "communication_protocols": ["HTTP/1.1"],
        })
        self.assertEqual(
            next(item for item in untested_protocol if item["key"] == "http2-bomb-apache")["status"],
            "review",
        )

    def test_envoy_http2_bomb_class_uses_its_vendor_cve_and_branch_fix(self):
        affected = scanner_app.assess_server_dos({
            "server_name": "Envoy", "server_version": "1.37.2",
            "communication_protocols": ["HTTP/2"],
        })
        item = next(item for item in affected if item["key"] == "http2-bomb-envoy")
        self.assertEqual(item["status"], "affected")
        self.assertEqual(item["cve"], "CVE-2026-47774")

        fixed = scanner_app.assess_server_dos({
            "server_name": "Envoy", "server_version": "1.37.3",
            "communication_protocols": ["HTTP/2"],
        })
        self.assertEqual(
            next(item for item in fixed if item["key"] == "http2-bomb-envoy")["status"],
            "not_affected",
        )

    def test_http2_bomb_cve_attribution_is_product_specific(self):
        nginx = scanner_app.assess_server_dos({
            "server_name": "nginx", "server_version": "1.29.7",
            "communication_protocols": ["HTTP/2"],
        })
        nginx_bomb = next(item for item in nginx if item["key"] == "http2-bomb-nginx")
        self.assertEqual(nginx_bomb["status"], "affected")
        self.assertIsNone(nginx_bomb["cve"])
        self.assertIn("no nginx-specific CVE", nginx_bomb["source"])

        pingora = scanner_app.assess_server_dos({
            "server_name": "Pingora", "server_version": "0.8.0",
            "communication_protocols": ["HTTP/2"],
        })
        pingora_bomb = next(item for item in pingora if item["key"] == "http2-bomb-pingora")
        self.assertEqual(pingora_bomb["status"], "review")
        self.assertIsNone(pingora_bomb["cve"])

    def test_configuration_dependent_dos_is_review_not_affected(self):
        assessments = scanner_app.assess_server_dos({
            "server_name": "Microsoft-IIS", "server_version": "10.0",
            "communication_protocols": ["HTTP/2"],
        })
        self.assertTrue(assessments)
        self.assertTrue(all(item["status"] == "review" for item in assessments))

        slowloris = scanner_app.assess_server_dos({
            "server_name": "nginx", "server_version": "1.29.8",
            "communication_protocols": ["HTTP/1.1"],
        })
        item = next(item for item in slowloris if item["key"] == "slowloris-review")
        self.assertEqual(item["status"], "review")
        self.assertIsNone(item["cve"])
        unknown_protocol = scanner_app.assess_server_dos({
            "server_name": "nginx", "server_version": "1.29.8",
        })
        rapid_reset = next(item for item in unknown_protocol if item["key"] == "rapid-reset-review")
        self.assertIsNone(rapid_reset["protocol_observed"])
        self.assertIn("Needs verification that HTTP/2 is exposed", rapid_reset["reason"])
        self.assertEqual(scanner_app.assess_server_dos({
            "server_name": "Apache-Coyote", "server_version": "1.1",
            "communication_protocols": ["HTTP/1.1"],
        }), [])

    def test_extracts_wappalyzer_cdn_and_waf_signals(self):
        output = json.dumps({
            "url": "https://example.com/", "tech": ["Cloudflare", "WordPress:6.9.5"],
            "cdn": True, "cdn_name": "cloudflare", "cdn_type": "waf",
        })
        signals = scanner_app.httpx_wappalyzer_edge_signals(output)
        self.assertTrue(signals["checked"])
        self.assertEqual(signals["cdn_providers"], ["Cloudflare"])
        self.assertEqual(signals["waf_providers"], ["Cloudflare"])
        self.assertEqual(signals["matches"][0]["technology"], "Cloudflare")

    def test_wappalyzer_edge_signal_skips_direct_origin_checker(self):
        results = {
            "headers": {"output": "server: nginx"},
            "httpx": {"output": json.dumps({
                "url": "https://example.com/", "tech": ["Cloudflare"],
                "cdn": True, "cdn_name": "cloudflare", "cdn_type": "waf",
            })},
            "waf": {"output": "No WAF detected"}, "wordpress": {"output": ""},
            "technology": {"output": ""}, "dns": {"output": ""}, "robots": {"output": ""},
        }
        with patch.object(scanner_app, "run_local_version_check") as checker:
            report = scanner_app.analyze(results, "https://example.com/")
        checker.assert_not_called()
        self.assertTrue(report["cdn_detected"])
        self.assertTrue(report["waf_detected"])
        self.assertIn("httpx + WappalyzerGo", report["edge_detection_sources"])
        self.assertEqual(report["edge_confidence"], "single_source")

    def test_wappalyzer_and_wafw00f_confirmation_is_recorded(self):
        results = {
            "headers": {"output": "server: cloudflare\ncf-ray: abc123"},
            "httpx": {"output": json.dumps({
                "url": "https://example.com/", "tech": ["Cloudflare"],
                "cdn": True, "cdn_name": "cloudflare", "cdn_type": "waf",
            })},
            "waf": {"output": "[+] The site is behind Cloudflare (Cloudflare Inc.) WAF."},
            "wordpress": {"output": ""}, "technology": {"output": ""},
            "dns": {"output": ""}, "robots": {"output": ""},
        }
        report = scanner_app.analyze(results, "https://example.com/")
        self.assertEqual(report["edge_confidence"], "confirmed")
        self.assertEqual(report["waf_engine_agreement"], "agree")
        self.assertEqual(report["wafw00f_providers"], ["Cloudflare"])
        self.assertEqual(report["waf_providers"], ["Cloudflare"])

    def test_missing_second_edge_engine_never_asserts_unshielded(self):
        results = {
            "headers": {"output": "server: nginx"},
            "httpx": {"output": json.dumps({"url": "https://example.com/", "tech": ["Nginx"]})},
            "waf": {"ok": False, "output": "timed out"}, "wordpress": {"output": ""},
            "technology": {"output": ""}, "dns": {"output": ""}, "robots": {"output": ""},
        }
        report = scanner_app.analyze(results)
        self.assertFalse(report["edge_checked"])
        self.assertFalse(report["unshielded"])
        self.assertEqual(report["edge_confidence"], "incomplete")

    def test_non_edge_wappalyzer_technology_is_not_a_cdn(self):
        signals = scanner_app.httpx_wappalyzer_edge_signals(json.dumps({"tech": ["WordPress:6.9.5", "PHP:8.3"]}))
        self.assertEqual(signals["cdn_providers"], [])
        self.assertEqual(signals["waf_providers"], [])

    def test_flags_requested_version_and_unshielded_target(self):
        results = {
            "headers": {"output": "server: nginx"},
            "httpx": {"output": json.dumps({"url": "https://example.com/", "tech": ["Nginx"]})},
            "waf": {"output": "No WAF detected by the generic detection"},
            "wordpress": {"output": "WordPress version 6.9.2 identified"},
            "technology": {"output": "WordPress"},
            "dns": {"output": "192.0.2.1"},
            "robots": {"output": "User-agent: *"},
        }
        report = analyze(results)
        self.assertTrue(report["target_version_detected"])
        self.assertTrue(report["unshielded"])
        self.assertEqual(report["edge_confidence"], "negative_consensus")
        self.assertEqual(report["dns_records"], ["192.0.2.1"])
        self.assertEqual(report["security_headers_present"], 0)

    def test_affected_wordpress_ranges_include_short_dot_zero_versions(self):
        for version in ("6.9", "6.9.0", "6.9.1", "6.9.4", "7.0", "7.0.0", "7.0.1"):
            with self.subTest(version=version):
                self.assertTrue(scanner_app.is_affected_wordpress_version(version))
        for version in ("6.8.9", "6.9.5", "7.0.2", "7.1.0"):
            with self.subTest(version=version):
                self.assertFalse(scanner_app.is_affected_wordpress_version(version))

    def test_saved_affected_filter_derives_from_version_not_stale_flag(self):
        reports = [{"scans": [
            {"url": "https://short.example/", "analysis": {
                "wordpress_versions": ["7.0"], "target_version_detected": False,
            }},
            {"url": "https://safe.example/", "analysis": {
                "wordpress_versions": ["7.0.2"], "target_version_detected": True,
            }},
        ]}]
        targets = scanner_app.stored_targets(reports, {"filter": "monitored"})
        self.assertEqual([target["url"] for target in targets], ["https://short.example/"])

    def test_security_header_analysis(self):
        results = {
            "headers": {"output": "HTTP/2 200\nstrict-transport-security: max-age=1\nx-frame-options: DENY"},
            "httpx": {"output": ""},
            "waf": {"output": "No WAF detected"},
            "wordpress": {"output": ""},
            "technology": {"output": ""},
            "dns": {"output": ""},
            "robots": {"output": ""},
        }
        report = analyze(results)
        self.assertEqual(report["security_headers_present"], 2)
        self.assertIn("CSP", report["missing_security_headers"])

    def test_unreachable_target_does_not_get_an_exposure_score(self):
        results = {
            "headers": {"ok": False, "output": "connection failed"},
            "wordpress_homepage": {"ok": False, "output": "connection failed"},
            "wordpress": {"ok": False, "output": "scan aborted"},
            "waf": {"ok": False, "output": "connection failed"},
            "technology": {"ok": False, "output": ""},
            "httpx": {"ok": True, "output": ""},
            "dns": {"ok": True, "output": "192.0.2.1"},
            "robots": {"ok": False, "output": "curl: connection failed"},
        }
        report = analyze(results)
        self.assertFalse(report["reachable"])
        self.assertFalse(report["unshielded"])
        self.assertFalse(report["robots_found"])
        self.assertEqual(report["risk_score"], 0)

    def test_history_stores_compact_report_and_applies_filter(self):
        summary = {
            "targets": 1, "unshielded": 1, "monitored_wordpress": 0,
            "wordpress": 1, "average_risk": 65,
        }
        scan = {"url": "https://example.com/", "analysis": {"risk_score": 65}, "results": {"headers": {"output": "large raw output"}}}
        with TemporaryDirectory() as directory, patch.object(scanner_app, "SCAN_LOG_FILE", Path(directory) / "history.json"):
            stored = scanner_app.store_scan_report([scan], summary, [])
            self.assertNotIn("results", scanner_app.load_stored_reports()[0]["scans"][0])
            with scanner_app.app.test_client() as client:
                response = client.get("/api/history?filter=high")
            data = response.get_json()
            self.assertEqual(data["total"], 1)
            self.assertEqual(data["reports"][0]["id"], stored["id"])

    def test_history_page_is_available(self):
        with scanner_app.app.test_client() as client:
            response = client.get("/history")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Saved scan", response.data)

    def test_server_queue_state_survives_a_new_request(self):
        with TemporaryDirectory() as directory, patch.object(
            scanner_app, "QUEUE_STATE_FILE", Path(directory) / "queue.json"
        ):
            with scanner_app.app.test_client() as client:
                saved = client.post("/api/queue", json={
                    "pending": ["example.com"], "paused": True, "concurrency": 3,
                    "authorized": True, "run_wordpress_checks": True,
                    "saved_at": "2026-08-03T04:00:00.000Z",
                })
                restored = client.get("/api/queue")
            self.assertEqual(saved.status_code, 200)
            self.assertEqual(restored.status_code, 200)
            self.assertEqual(restored.get_json()["pending"], ["https://example.com/"])
            self.assertTrue(restored.get_json()["authorized"])
            self.assertTrue(restored.get_json()["run_wordpress_checks"])

    def test_queue_persists_only_pending_authorized_force_rescans(self):
        with TemporaryDirectory() as directory, patch.object(
            scanner_app, "QUEUE_STATE_FILE", Path(directory) / "queue.json"
        ):
            with scanner_app.app.test_client() as client:
                response = client.post("/api/queue", json={
                    "session_id": "retail", "pending": ["one.example", "two.example"],
                    "force_rescan_urls": ["one.example", "not-pending.example"],
                    "paused": True, "authorized": True, "run_wordpress_checks": True,
                })
                restored = client.get("/api/queue?session_id=retail")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(restored.get_json()["force_rescan_urls"], ["https://one.example/"])

    def test_scan_queues_are_isolated_between_browser_sessions(self):
        with TemporaryDirectory() as directory, patch.object(
            scanner_app, "QUEUE_STATE_FILE", Path(directory) / "queue.json"
        ):
            with scanner_app.app.test_client() as client:
                saved = client.post("/api/queue", json={
                    "session_id": "session-one", "pending": ["one.example"],
                    "paused": True, "authorized": True,
                })
                same_session = client.get("/api/queue?session_id=session-one")
                new_session = client.get("/api/queue?session_id=session-two")
                sessions = client.get("/api/queue/sessions").get_json()["sessions"]
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(saved.get_json()["session_id"], "session-one")
        self.assertEqual(same_session.get_json()["session_id"], "session-one")
        self.assertEqual(same_session.get_json()["pending"], ["https://one.example/"])
        self.assertEqual(new_session.get_json()["pending"], [])
        self.assertEqual(sessions[0]["id"], "session-one")
        self.assertEqual(sessions[0]["count"], 1)

    def test_sessionless_queue_update_cannot_replace_class_scoped_queues(self):
        scoped_store = {"version": 2, "sessions": {
            "retail": scanner_app.default_queue_state() | {
                "pending": ["https://shop.example/"], "authorized": True,
            },
        }}
        with patch.object(scanner_app, "load_queue_store", return_value=scoped_store), \
             patch.object(scanner_app, "save_queue_state") as save_queue:
            with scanner_app.app.test_client() as client:
                response = client.post("/api/queue", json={
                    "pending": ["replacement.example"], "authorized": True,
                })
        self.assertEqual(response.status_code, 400)
        self.assertIn("session_id is required", response.get_json()["error"])
        save_queue.assert_not_called()

    def test_legacy_global_queue_is_not_restored_into_a_new_session(self):
        legacy = {
            "version": 1, "pending": ["https://old.example/"], "paused": True,
            "concurrency": 6, "authorized": True,
        }
        with TemporaryDirectory() as directory, patch.object(
            scanner_app, "QUEUE_STATE_FILE", Path(directory) / "queue.json"
        ), patch.object(scanner_app, "read_json_object", side_effect=lambda path: legacy if path.name == "queue.json" else None):
            with scanner_app.app.test_client() as client:
                response = client.get("/api/queue?session_id=fresh-session")
                avail = client.get("/api/queue?session_id=avail")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["pending"], [])
        self.assertEqual(avail.get_json()["pending"], ["https://old.example/"])

    def test_queue_targets_are_assigned_to_the_selected_class(self):
        class_state = {
            "version": 1,
            "classes": [{"id": "avail", "name": "avail"}, {"id": "retail", "name": "Retail"}],
            "assignments": {},
        }
        with TemporaryDirectory() as directory, \
             patch.object(scanner_app, "QUEUE_STATE_FILE", Path(directory) / "queue.json"), \
             patch.object(scanner_app, "load_target_classes", return_value=class_state), \
             patch.object(scanner_app, "save_target_classes") as save_classes:
            with scanner_app.app.test_client() as client:
                response = client.post("/api/queue", json={
                    "session_id": "retail", "pending": ["shop.example"], "authorized": True,
                })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(class_state["assignments"], {"https://shop.example/": "retail"})
        save_classes.assert_called_once()

    def test_server_queue_accepts_more_than_ten_thousand_targets(self):
        pending = [f"client-{index}.example" for index in range(10_001)]
        with TemporaryDirectory() as directory, patch.object(
            scanner_app, "QUEUE_STATE_FILE", Path(directory) / "queue.json"
        ):
            with scanner_app.app.test_client() as client:
                response = client.post("/api/queue", json={
                    "pending": pending, "paused": True, "concurrency": 6,
                    "authorized": True,
                })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.get_json()["pending"]), 10_001)

    def test_scan_api_has_no_ten_thousand_target_gate(self):
        targets = [f"client-{index}.example" for index in range(10_001)]
        with patch.object(scanner_app, "archive_storage_health", return_value={
            "recovery_required": False,
        }), patch.object(scanner_app, "ensure_storage_reserve"), patch.object(
            scanner_app, "cached_scans_for", side_effect=RuntimeError("batch reached scanner")
        ) as cached, patch.dict(scanner_app.app.config, {"TESTING": True}):
            with scanner_app.app.test_client() as client:
                with self.assertRaisesRegex(RuntimeError, "batch reached scanner"):
                    client.post("/api/scan", json={"urls": targets, "authorized": True})
        self.assertEqual(len(cached.call_args.args[0]), 10_001)

    def test_server_rejects_unauthorized_nonempty_queue(self):
        with TemporaryDirectory() as directory, patch.object(
            scanner_app, "QUEUE_STATE_FILE", Path(directory) / "queue.json"
        ):
            with scanner_app.app.test_client() as client:
                response = client.post("/api/queue", json={
                    "pending": ["example.com"], "authorized": False,
                })
            self.assertEqual(response.status_code, 400)

    def test_completed_target_is_reused_from_the_local_archive(self):
        analysis = {
            "analysis_version": scanner_app.ANALYSIS_VERSION,
            "unshielded": False, "target_version_detected": False, "wordpress_detected": False,
            "risk_score": 10, "vulnerable_plugins": [], "potentially_vulnerable_themes": [],
            "xmlrpc_accessible": False,
        }
        scan = {"url": "https://example.com/", "analysis": analysis, "results": {}}
        with TemporaryDirectory() as directory, patch.object(scanner_app, "SCAN_LOG_FILE", Path(directory) / "history.json"):
            with patch.object(scanner_app, "scan_target", return_value=scan) as run_scan:
                with scanner_app.app.test_client() as client:
                    first = client.post("/api/scan", json={"urls": ["example.com"], "authorized": True})
                    second = client.post("/api/scan", json={"urls": ["example.com"], "authorized": True})
            self.assertEqual(first.status_code, 200)
            self.assertEqual(second.status_code, 200)
            self.assertEqual(run_scan.call_count, 1)
            self.assertEqual(second.get_json()["reused_targets"], 1)
            self.assertTrue(second.get_json()["scans"][0]["cached"])

    def test_authorized_force_rescan_bypasses_cache_and_preserves_lead_and_review(self):
        previous = [{
            "id": "old-report", "timestamp": "2026-10-12T00:00:00+00:00", "summary": {},
            "scans": [{
                "lead_id": "existing-lead", "url": "https://example.com/", "analysis": {
                    "manual_review_status": "not_vulnerable", "vulnerability_validated": False,
                },
            }],
        }]
        completed = {"lead_id": "temporary", "url": "https://example.com/", "results": {}, "analysis": {
            "reachable": True, "unshielded": False, "target_version_detected": False,
            "wordpress_detected": True, "risk_score": 8, "vulnerable_plugins": [],
            "potentially_vulnerable_themes": [], "xmlrpc_accessible": False,
            "wordpress_checks_enabled": True,
        }}
        with patch.object(scanner_app, "archive_storage_health", return_value={"recovery_required": False}), \
             patch.object(scanner_app, "ensure_storage_reserve"), \
             patch.object(scanner_app, "load_stored_reports", return_value=previous), \
             patch.object(scanner_app, "cached_scans_for") as cached, \
             patch.object(scanner_app, "scan_target", return_value=completed) as scan_target, \
             patch.object(scanner_app, "store_scan_report", return_value={
                 "id": "new-report", "timestamp": "2026-10-13T00:00:00+00:00",
             }):
            with scanner_app.app.test_client() as client:
                response = client.post("/api/scan", json={
                    "urls": ["example.com"], "authorized": True,
                    "run_wordpress_checks": True, "force_rescan": True,
                })
        data = response.get_json()
        self.assertEqual(response.status_code, 200)
        cached.assert_not_called()
        scan_target.assert_called_once_with("https://example.com/", True)
        self.assertTrue(data["force_rescan"])
        self.assertEqual(data["scans"][0]["lead_id"], "existing-lead")
        self.assertEqual(data["scans"][0]["analysis"]["manual_review_status"], "not_vulnerable")

    def test_fast_scan_skips_all_wordpress_deep_tools(self):
        def fake_tool(name, url):
            outputs = {
                "headers": "HTTP/1.1 200 OK\nServer: nginx/1.26.3",
                "httpx": json.dumps({"webserver": "nginx/1.26.3"}),
                "waf": "No WAF detected", "technology": "WordPress", "dns": "192.0.2.1",
                "robots": "User-agent: *",
            }
            return {"name": name, "ok": True, "expected_miss": False, "output": outputs.get(name, ""),
                    "duration": 0, "error": None}

        with patch.object(scanner_app, "run_tool", side_effect=fake_tool) as run_tool, \
             patch.object(scanner_app, "probe_missing_component_versions") as component_probe, \
             patch.object(scanner_app, "run_local_version_check") as version_checker, \
             patch.object(scanner_app, "search_exploits_for_plugins_and_themes") as searchsploit:
            result = scanner_app.scan_target("https://example.com/", False)
        names = [call.args[0] for call in run_tool.call_args_list]
        self.assertTrue(names)
        self.assertFalse(any(scanner_app.is_wordpress_tool(name) for name in names))
        component_probe.assert_not_called()
        version_checker.assert_not_called()
        searchsploit.assert_not_called()
        self.assertFalse(result["analysis"]["wordpress_checks_enabled"])
        self.assertGreater(result["analysis"]["scan_usage"]["tools_skipped"], 0)
        self.assertEqual(result["analysis"]["scan_usage"]["protocol_probes"], 3)
        self.assertEqual(result["analysis"]["scan_usage"]["protocol_not_confirmed"], 3)

    def test_scan_api_forwards_explicit_fast_mode(self):
        analysis = {
            "unshielded": False, "target_version_detected": False, "wordpress_detected": False,
            "risk_score": 5, "reachable": True, "vulnerable_plugins": [],
            "potentially_vulnerable_themes": [], "xmlrpc_accessible": False,
            "wordpress_checks_enabled": False,
        }
        completed = {"url": "https://example.com/", "analysis": analysis, "results": {}}
        with TemporaryDirectory() as directory, \
             patch.object(scanner_app, "SCAN_LOG_FILE", Path(directory) / "history.json"), \
             patch.object(scanner_app, "scan_target", return_value=completed) as scan_target:
            with scanner_app.app.test_client() as client:
                response = client.post("/api/scan", json={
                    "urls": ["example.com"], "authorized": True, "run_wordpress_checks": False,
                })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(scan_target.call_args.args, ("https://example.com/", False))
        self.assertFalse(response.get_json()["wordpress_checks_enabled"])

    def test_searchsploit_uses_exact_name_and_parses_exploitdb_json(self):
        completed = scanner_app.subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout=json.dumps({"RESULTS_EXPLOIT": [{"Title": "Plugin issue", "EDB-ID": "123", "Type": "webapps", "Platform": "php", "Path": "/tmp/123.txt"}]}),
            stderr="",
        )
        with patch.object(scanner_app.subprocess, "run", return_value=completed) as run:
            result = scanner_app.run_searchsploit("Exact Plugin Name")
        self.assertEqual(run.call_args.args[0], ["searchsploit", "-j", "-e", "Exact Plugin Name"])
        self.assertTrue(result["ok"])
        self.assertEqual(result["exploits"][0]["edb_id"], "123")

    def test_saved_targets_support_version_and_no_cdn_filters(self):
        reports = [{"scans": [
            {"url": "https://version.example/", "analysis": {"wordpress_versions": ["6.9.4"], "cdn_detected": True}},
            {"url": "https://origin.example/", "analysis": {"wordpress_versions": [], "cdn_detected": False}},
        ]}]
        self.assertEqual(
            [target["url"] for target in scanner_app.stored_targets(reports, {"filter": "version"})],
            ["https://version.example/"],
        )
        self.assertEqual(
            [target["url"] for target in scanner_app.stored_targets(reports, {"filter": "no_cdn"})],
            ["https://origin.example/"],
        )
        reports[0]["scans"][1]["analysis"]["wordpress_versions"] = ["6.9.4"]
        self.assertEqual(
            [target["url"] for target in scanner_app.stored_targets(reports, {"filter": "version,no_cdn"})],
            ["https://origin.example/"],
        )

    def test_saved_targets_support_server_query_and_protocol_filters(self):
        reports = [{"scans": [
            {"url": "https://nginx.example/", "analysis": {
                "server_banner": "nginx/1.26.3", "server_name": "nginx", "server_version": "1.26.3",
                "communication_protocol": "HTTP/2", "communication_protocols": ["HTTP/2"],
            }},
            {"url": "https://legacy.example/", "analysis": {
                "server_banner": "Apache", "server_name": "Apache", "server_version": None,
                "communication_protocol": "HTTP/1.1", "communication_protocols": ["HTTP/1.1"],
            }},
        ]}]
        targets = scanner_app.stored_targets(reports, {
            "filter": "server_version,protocol_http2", "server_query": "NGINX 1.26",
        })
        self.assertEqual([target["url"] for target in targets], ["https://nginx.example/"])
        targets = scanner_app.stored_targets(reports, {"filter": "protocol_http1"})
        self.assertEqual([target["url"] for target in targets], ["https://legacy.example/"])

    def test_saved_targets_support_server_dos_filters(self):
        reports = [{"scans": [
            {"url": "https://affected.example/", "analysis": {
                "server_banner": "Envoy/1.37.2", "server_name": "Envoy", "server_version": "1.37.2",
                "communication_protocol": "HTTP/2", "communication_protocols": ["HTTP/2"],
            }},
            {"url": "https://fixed.example/", "analysis": {
                "server_banner": "Envoy/1.37.3", "server_name": "Envoy", "server_version": "1.37.3",
                "communication_protocol": "HTTP/2", "communication_protocols": ["HTTP/2"],
            }},
        ]}]
        affected = scanner_app.stored_targets(reports, {"filter": "dos_affected,http2_bomb"})
        self.assertEqual([target["url"] for target in affected], ["https://affected.example/"])
        review = scanner_app.stored_targets(reports, {"filter": "dos_review"})
        self.assertEqual(
            {target["url"] for target in review},
            {"https://affected.example/", "https://fixed.example/"},
        )

    def test_saved_server_version_is_backfilled_without_rescanning(self):
        reports = [{"scans": [{"url": "https://archived.example/", "analysis": {
            "wappalyzer_technologies": ["WordPress:6.9.5", "Nginx:1.31.1"],
        }}]}]
        targets = scanner_app.stored_targets(reports, {
            "filter": "server_version", "server_query": "nginx/1.31",
        })
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["analysis"]["server_version"], "1.31.1")
        self.assertEqual(targets[0]["analysis"]["server_evidence"][0]["source"],
                         "archived Wappalyzer technology")

    def test_history_endpoint_paginates_filtered_targets(self):
        reports = [{"id": "batch", "timestamp": "2026-08-09T12:00:00+00:00", "summary": {}, "scans": [
            {"url": f"https://site-{index}.example/", "analysis": {
                "server_banner": "nginx/1.26.3", "server_name": "nginx", "server_version": "1.26.3",
            }} for index in range(5)
        ]}]
        with patch.object(scanner_app, "load_stored_reports", return_value=reports):
            with scanner_app.app.test_client() as client:
                response = client.get("/api/history?filter=server_version&server_query=nginx&limit=2&offset=2")
        data = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["filtered_total"], 5)
        self.assertEqual(len(data["targets"]), 2)
        self.assertEqual(data["next_offset"], 4)
        self.assertTrue(data["has_more"])

    def test_classes_default_scanned_and_queued_websites_to_avail_and_allow_moves(self):
        reports = [{"id": "batch", "timestamp": "2026-08-09T12:00:00+00:00", "summary": {}, "scans": [{
            "url": "https://scanned.example/", "analysis": {"scan_status": "complete"},
        }]}]
        queue = {
            "pending": ["https://scanned.example/", "https://queued.example/"],
            "saved_at": "2026-08-09T12:05:00+00:00",
        }
        with TemporaryDirectory() as directory, \
             patch.object(scanner_app, "SCAN_LOG_FILE", Path(directory) / "history.json"), \
             patch.object(scanner_app, "load_stored_reports", return_value=reports), \
             patch.object(scanner_app, "all_queue_states", return_value=[queue]), \
             patch.object(scanner_app, "archive_storage_health", return_value={"recovery_required": False}):
            with scanner_app.app.test_client() as client:
                listing = client.get("/api/classes").get_json()["classes"]
                created = client.post("/api/classes", json={"name": "Priority"})
                class_id = created.get_json()["id"]
                moved = client.patch("/api/classes/assignment", json={
                    "url": "https://scanned.example/", "class_id": class_id,
                })
                avail = client.get("/api/history?class_id=avail").get_json()
                priority = client.get(f"/api/history?class_id={class_id}").get_json()

        self.assertEqual(listing[0], {
            "id": "avail", "name": "avail", "total": 2, "scanned": 1, "queued": 2,
        })
        self.assertEqual(created.status_code, 201)
        self.assertEqual(moved.status_code, 200)
        self.assertEqual([item["url"] for item in avail["targets"]], ["https://queued.example/"])
        self.assertEqual(avail["targets"][0]["queue_status"], "queued")
        self.assertEqual([item["url"] for item in priority["targets"]], ["https://scanned.example/"])

    def test_history_page_exposes_lazy_class_picker(self):
        with scanner_app.app.test_client() as client:
            response = client.get("/history")
        self.assertIn(b'id="archive-class-list"', response.data)
        self.assertIn(b'id="archive-class-form"', response.data)
        self.assertIn(b"Choose a class to load", response.data)

    def test_scanner_page_exposes_class_picker_and_new_class_action(self):
        with scanner_app.app.test_client() as client:
            response = client.get("/")
        self.assertIn(b'id="scan-session-select"', response.data)
        self.assertIn(b'id="new-scan-class"', response.data)
        self.assertIn(b"CLIENT CLASS", response.data)

    def test_history_url_export_includes_every_filtered_target_one_per_line(self):
        reports = [{"id": "batch", "timestamp": "2026-08-09T12:00:00+00:00", "summary": {}, "scans": [
            {"url": "https://one.example/", "analysis": {
                "server_banner": "nginx/1.29.8", "server_name": "nginx", "server_version": "1.29.8",
                "cdn_detected": False,
            }},
            {"url": "https://two.example/path", "analysis": {
                "server_banner": "nginx/1.29.8", "server_name": "nginx", "server_version": "1.29.8",
                "cdn_detected": False,
            }},
            {"url": "https://excluded.example/", "analysis": {
                "server_banner": "Apache/2.4.68", "server_name": "Apache", "server_version": "2.4.68",
                "cdn_detected": False,
            }},
        ]}]
        with patch.object(scanner_app, "load_stored_reports", return_value=reports):
            with scanner_app.app.test_client() as client:
                response = client.get("/api/history/urls?filter=server_version,no_cdn&server_query=nginx")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_data(as_text=True), "https://one.example/\nhttps://two.example/path\n")
        self.assertEqual(response.headers["X-Result-Count"], "2")
        self.assertIn("attachment", response.headers["Content-Disposition"])

    def test_pages_include_filtered_url_export_controls(self):
        with scanner_app.app.test_client() as client:
            index = client.get("/")
            history = client.get("/history")
        self.assertIn(b'id="export-filtered-urls"', index.data)
        self.assertIn(b'id="export-archive-urls"', index.data)
        self.assertIn(b'id="export-archive-urls"', history.data)

    def test_saved_targets_support_component_and_searchsploit_filters(self):
        reports = [{"scans": [{"url": "https://components.example/", "analysis": {
            "plugins_detected": [{"slug": "example", "name": "Example", "version": "1.2.3", "vulnerable": True}],
            "themes_detected": [{"name": "Theme", "version": None}],
            "plugin_exploits": {"example": {"exploits_found": 1, "name_matches": 1, "applicable_matches": 1}},
        }}]}]
        targets = scanner_app.stored_targets(reports, {"filter": "plugin_version,theme,searchsploit_match"})
        self.assertEqual([target["url"] for target in targets], ["https://components.example/"])

    def test_saved_targets_support_missing_component_version_filter(self):
        reports = [{"scans": [{"url": "https://components.example/", "analysis": {
            "plugins_detected": [{"slug": "example", "version": None}], "themes_detected": [],
        }}]}]
        targets = scanner_app.stored_targets(reports, {"filter": "component_version_missing"})
        self.assertEqual([target["url"] for target in targets], ["https://components.example/"])

    def test_searchsploit_name_match_is_not_a_version_match(self):
        item = {
            "name": "Really Simple Security", "version": "9.4.1", "vulnerable": False,
            "vulnerable_through": "9.1.1.1", "cves": ["CVE-2024-10924"],
        }
        result = {"count": 1, "exploits": [{
            "title": "Really Simple Security 9.1.1.1 - Authentication Bypass",
            "codes": "CVE-2024-10924",
        }]}
        classified = scanner_app.classify_exploit_matches(item, result)
        self.assertEqual(classified["name_matches"], 1)
        self.assertEqual(classified["applicable_matches"], 0)
        self.assertEqual(classified["applicability"], "not_applicable")

    def test_searchsploit_runs_a_separate_detected_version_query(self):
        plugin = {
            "slug": "really-simple-ssl", "name": "Really Simple Security",
            "search_name": "Really Simple Security", "version": "9.4.1", "vulnerable": False,
            "vulnerable_through": "9.1.1.1", "cves": ["CVE-2024-10924"],
        }

        def fake_lookup(query, *, exact=True):
            count = 1 if query == "Really Simple Security" else 0
            return {"query": query, "ok": True, "error": None, "duration": 0.01, "count": count,
                    "exploits": [{"title": "Really Simple Security 9.1.1.1", "codes": "CVE-2024-10924"}] if count else []}

        with patch.object(scanner_app, "run_searchsploit", side_effect=fake_lookup) as lookup:
            result = scanner_app.search_exploits_for_plugins_and_themes([plugin], [])
        self.assertEqual([call.args[0] for call in lookup.call_args_list],
                         ["WordPress Plugin Really Simple Security", "Really Simple Security",
                          "WordPress Plugin Really Simple Security 9.4.1"])
        self.assertEqual([call.kwargs.get("exact", True) for call in lookup.call_args_list], [False, True, False])
        item = result["plugins"]["really-simple-ssl"]
        self.assertEqual(item["name_matches"], 1)
        self.assertEqual(item["version_query_matches"], 0)
        self.assertEqual(item["applicable_matches"], 0)

    def test_searchsploit_title_ranges_are_checked_against_detected_version(self):
        less_than = scanner_app.title_version_applicability(
            "WordPress Plugin Example < 3.5 - SQL Injection", "3.4.9"
        )
        self.assertTrue(less_than["applicable"])
        self.assertEqual(less_than["constraint"], "< 3.5")
        self.assertFalse(scanner_app.title_version_applicability(
            "WordPress Plugin Example < 3.5 - SQL Injection", "3.5.0"
        )["applicable"])
        self.assertTrue(scanner_app.title_version_applicability(
            "WordPress Plugin Example <= 3.5 - SQL Injection", "3.5.0"
        )["applicable"])
        self.assertTrue(scanner_app.title_version_applicability(
            "WordPress Plugin Example versions 2.1 through 3.5", "3.2.0"
        )["applicable"])

    def test_range_applicable_searchsploit_result_is_marked_vulnerable(self):
        item = {"slug": "example", "name": "Example", "version": "3.4.9", "vulnerable": False, "cves": []}
        result = {"count": 1, "exploits": [{
            "title": "WordPress Plugin Example < 3.5 - SQL Injection", "codes": "", "edb_id": "123",
        }]}
        classified = scanner_app.classify_exploit_matches(item, result)
        self.assertEqual(classified["applicable_matches"], 1)
        self.assertEqual(classified["range_applicable_matches"], 1)
        self.assertTrue(classified["evaluated_exploits"][0]["version_applicable"])
        exploit_search = {"plugins": {"example": classified}, "themes": {}}
        scanner_app.apply_searchsploit_applicability([item], [], exploit_search)
        self.assertTrue(item["vulnerable"])
        self.assertTrue(item["searchsploit_vulnerable"])

    def test_contextual_search_rejects_similarly_named_plugin(self):
        contextual = {"ok": True, "query": "WordPress Plugin WP File Manager", "duration": 0.1,
                      "exploits": [
                          {"title": "WordPress Plugin WP-Filebase Download Manager 0.2.9", "edb_id": "1"},
                          {"title": "WordPress Plugin wp-FileManager 6.8 - RCE", "edb_id": "2"},
                      ]}
        exact = {"ok": True, "query": "WP File Manager", "duration": 0.1, "exploits": []}
        merged = scanner_app.merge_searchsploit_results(contextual, exact, "WP File Manager")
        self.assertEqual([item["edb_id"] for item in merged["exploits"]], ["2"])

    def test_archived_analysis_is_reused_without_a_schema_rescan(self):
        old_analysis = {
            "analysis_version": 4, "unshielded": False, "target_version_detected": False,
            "wordpress_detected": False, "risk_score": 10, "vulnerable_plugins": [],
            "potentially_vulnerable_themes": [], "xmlrpc_accessible": False,
        }
        reports = [{"scans": [{"url": "https://example.com/", "analysis": old_analysis}]}]
        with patch.object(scanner_app, "load_stored_reports", return_value=reports):
            cached = scanner_app.cached_scans_for(["https://example.com/"])
        self.assertTrue(cached["https://example.com/"]["cached"])

    def test_manual_vulnerability_validation_is_saved(self):
        summary = {"targets": 1, "unshielded": 0, "monitored_wordpress": 0, "wordpress": 0, "average_risk": 0}
        scan = {"url": "https://example.com/", "analysis": {"risk_score": 0}, "results": {}}
        with TemporaryDirectory() as directory, patch.object(scanner_app, "SCAN_LOG_FILE", Path(directory) / "history.json"):
            scanner_app.store_scan_report([scan], summary, [])
            with scanner_app.app.test_client() as client:
                response = client.post("/api/history/validation", json={"url": "https://example.com/", "validated": True})
            self.assertEqual(response.status_code, 200)
            analysis = scanner_app.load_stored_reports()[0]["scans"][0]["analysis"]
            self.assertTrue(analysis["vulnerability_validated"])
            self.assertEqual(analysis["manual_review_status"], "vulnerable")

    def test_manual_not_vulnerable_status_is_saved(self):
        summary = {"targets": 1, "unshielded": 0, "monitored_wordpress": 0, "wordpress": 0, "average_risk": 0}
        scan = {"url": "https://example.com/", "analysis": {"risk_score": 0}, "results": {}}
        with TemporaryDirectory() as directory, patch.object(scanner_app, "SCAN_LOG_FILE", Path(directory) / "history.json"):
            scanner_app.store_scan_report([scan], summary, [])
            with scanner_app.app.test_client() as client:
                response = client.post("/api/history/validation", json={
                    "url": "https://example.com/", "status": "not_vulnerable"
                })
            self.assertEqual(response.status_code, 200)
            analysis = scanner_app.load_stored_reports()[0]["scans"][0]["analysis"]
            self.assertEqual(analysis["manual_review_status"], "not_vulnerable")
            self.assertFalse(analysis["vulnerability_validated"])

    def test_manual_filters_are_or_grouped_and_combine_with_other_filters(self):
        reports = [{"timestamp": "2026-08-02T12:00:00+00:00", "id": "manual-test", "scans": [
            {"url": "https://safe.example/", "analysis": {
                "manual_review_status": "not_vulnerable", "wordpress_detected": True
            }},
            {"url": "https://unchecked.example/", "analysis": {
                "manual_review_status": "unchecked", "wordpress_detected": True
            }},
            {"url": "https://vulnerable.example/", "analysis": {
                "manual_review_status": "vulnerable", "wordpress_detected": False
            }},
        ]}]
        manual = scanner_app.stored_targets(reports, {
            "filter": "manual_unchecked,manual_vulnerable"
        })
        self.assertEqual(
            {target["url"] for target in manual},
            {"https://unchecked.example/", "https://vulnerable.example/"},
        )
        combined = scanner_app.stored_targets(reports, {
            "filter": "wordpress,manual_unchecked,manual_vulnerable"
        })
        self.assertEqual([target["url"] for target in combined], ["https://unchecked.example/"])

    def test_manual_status_maps_legacy_validation_flag(self):
        self.assertEqual(scanner_app.manual_review_status({"vulnerability_validated": True}), "vulnerable")
        self.assertEqual(scanner_app.manual_review_status({}), "unchecked")

    def test_request_desync_matches_exact_apache_boundary_without_claiming_exploit(self):
        affected = scanner_app.assess_request_desync({
            "server_name": "Apache", "server_version": "2.4.55",
            "communication_protocols": ["HTTP/1.1"],
        })
        matches = {item["cve"]: item for item in affected["desync_version_advisories"]}
        self.assertEqual(matches["CVE-2023-25690"]["status"], "version_match")
        self.assertFalse(matches["CVE-2023-25690"]["setup_verified"])
        self.assertEqual(affected["desync_version_match_count"], 1)
        self.assertFalse(affected["desync_active_validation"])

        fixed = scanner_app.assess_request_desync({
            "server_name": "Apache", "server_version": "2.4.56",
            "communication_protocols": ["HTTP/1.1"],
        })
        self.assertNotIn("CVE-2023-25690", {
            item["cve"] for item in fixed["desync_version_advisories"]
        })

    def test_request_desync_requires_compatible_advisory_protocol(self):
        result = scanner_app.assess_request_desync({
            "server_name": "Apache", "server_version": "2.4.55",
            "protocol_compatibility": [{
                "family": "HTTP/1", "protocol": "HTTP/1.x", "supported": False,
            }],
        })
        advisory = next(item for item in result["desync_version_advisories"]
                        if item["cve"] == "CVE-2023-25690")
        self.assertEqual(advisory["status"], "not_exposed")
        self.assertEqual(result["desync_version_match_count"], 0)
        cl0 = next(item for item in result["desync_assessments"] if item["key"] == "cl0")
        self.assertEqual(cl0["status"], "not_exposed")

    def test_haproxy_request_smuggling_branch_boundaries(self):
        def cves(version):
            result = scanner_app.assess_request_desync({
                "server_name": "HAProxy", "server_version": version,
                "communication_protocols": ["HTTP/1.1"],
            })
            return {item["cve"] for item in result["desync_version_advisories"]
                    if item["status"] == "version_match"}

        self.assertIn("CVE-2021-40346", cves("2.4.3"))
        self.assertNotIn("CVE-2021-40346", cves("2.4.4"))
        self.assertIn("CVE-2023-40225", cves("2.8.1"))
        self.assertNotIn("CVE-2023-40225", cves("2.8.2"))

    def test_desync_variants_record_all_requirements_and_h2_compatibility(self):
        compatible = scanner_app.assess_request_desync({
            "communication_protocols": ["HTTP/2"],
        })
        h20 = next(item for item in compatible["desync_assessments"] if item["key"] == "h2-zero")
        self.assertEqual(h20["status"], "review")
        self.assertEqual(len(h20["requirement_evidence"]), len(h20["requirements"]))
        self.assertIn("downgrade to HTTP/1 upstream", h20["unverified_requirements"])
        self.assertFalse(h20["active_validation"])

        incompatible = scanner_app.assess_request_desync({
            "protocol_compatibility": [{
                "family": "HTTP/2", "protocol": "HTTP/2", "supported": False,
            }],
        })
        h20 = next(item for item in incompatible["desync_assessments"] if item["key"] == "h2-zero")
        self.assertEqual(h20["status"], "not_exposed")

    def test_proxy_product_and_header_evidence_are_retained_for_cl0_review(self):
        result = scanner_app.assess_request_desync({
            "server_name": "HAProxy", "server_version": "2.8.2",
            "communication_protocols": ["HTTP/1.1"],
            "proxy_header_evidence": [{"name": "via", "value": "edge-gateway"}],
        })
        self.assertTrue(result["desync_surface"]["front_end_chain_detected"])
        evidence = " ".join(result["desync_surface"]["front_end_evidence"])
        self.assertIn("HAProxy", evidence)
        self.assertIn("via: edge-gateway", evidence)

    def test_saved_targets_support_desync_and_proxy_filters(self):
        reports = [{"scans": [
            {"url": "https://match.example/", "analysis": {
                "server_name": "HAProxy", "server_version": "2.8.1",
                "communication_protocols": ["HTTP/1.1"],
            }},
            {"url": "https://fixed.example/", "analysis": {
                "server_name": "nginx", "server_version": "1.29.8",
                "communication_protocols": ["HTTP/1.1"],
            }},
        ]}]
        targets = scanner_app.stored_targets(reports, {
            "filter": "desync_version_match,proxy_chain,cl0_review",
        })
        self.assertEqual([target["url"] for target in targets], ["https://match.example/"])

    def test_detailed_history_export_has_one_row_per_filtered_url_and_cl0_state(self):
        reports = [{"id": "batch", "timestamp": "2026-08-09T12:00:00+00:00", "summary": {}, "scans": [
            {"url": "https://one.example/", "analysis": {
                "server_banner": "HAProxy/2.8.1", "server_name": "HAProxy", "server_version": "2.8.1",
                "communication_protocol": "HTTP/1.1", "communication_protocols": ["HTTP/1.1"],
                "cdn_detected": False,
            }},
            {"url": "https://excluded.example/", "analysis": {
                "server_banner": "nginx/1.29.8", "server_name": "nginx", "server_version": "1.29.8",
                "communication_protocol": "HTTP/1.1", "communication_protocols": ["HTTP/1.1"],
                "cdn_detected": True,
            }},
        ]}]
        with patch.object(scanner_app, "load_stored_reports", return_value=reports):
            with scanner_app.app.test_client() as client:
                response = client.get("/api/history/export.csv?filter=desync_version_match,no_cdn")
        rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["X-Result-Count"], "1")
        self.assertEqual([row["URL"] for row in rows], ["https://one.example/"])
        self.assertEqual(rows[0]["Desync active validation"], "not performed")
        self.assertIn("CVE-2023-40225", rows[0]["Desync version advisories"])
        self.assertIn("setup unverified", rows[0]["CL.0/desync conclusion"])

    def test_server_attack_guide_and_desync_controls_are_available(self):
        with scanner_app.app.test_client() as client:
            guide = client.get("/docs/server-attack-compatibility.md")
            index = client.get("/")
            history = client.get("/history")
        self.assertEqual(guide.status_code, 200)
        self.assertIn(b"CL.0 and request-desynchronization variants", guide.data)
        self.assertIn(b"CVE-2023-25690", guide.data)
        for page in (index, history):
            self.assertIn(b'value="cl0_review"', page.data)
            self.assertIn(b'value="proxy_chain"', page.data)
        self.assertIn(b'id="export-archive-csv"', history.data)

    def test_archive_uses_last_good_backup_when_primary_is_corrupt(self):
        reports = [{"id": "saved", "scans": [{"url": "https://saved.example/", "analysis": {}}]}]
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "scan_log.json"
            with patch.object(scanner_app, "SCAN_LOG_FILE", primary):
                scanner_app.save_stored_reports(reports)
                last_good, _ = scanner_app.backup_paths(primary)
                self.assertTrue(last_good.exists())
                primary.write_text("")
                self.assertEqual(scanner_app.load_stored_reports(), reports)
                health = scanner_app.archive_storage_health()
                self.assertTrue(health["using_backup"])
                self.assertFalse(health["recovery_required"])

    def test_archive_blocks_writes_when_primary_is_empty_without_backup(self):
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "scan_log.json"
            primary.write_text("")
            with patch.object(scanner_app, "SCAN_LOG_FILE", primary):
                with self.assertRaises(scanner_app.ArchiveRecoveryRequired):
                    scanner_app.save_stored_reports([])
                self.assertEqual(primary.stat().st_size, 0)

    def test_atomic_archive_save_creates_fsynced_primary_and_backup(self):
        reports = [{"id": "saved", "scans": []}]
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "scan_log.json"
            with patch.object(scanner_app, "SCAN_LOG_FILE", primary):
                scanner_app.save_stored_reports(reports)
                last_good, _ = scanner_app.backup_paths(primary)
                self.assertEqual(scanner_app.valid_report_payload(primary)["reports"], reports)
                self.assertEqual(scanner_app.valid_report_payload(last_good)["reports"], reports)
                self.assertEqual(primary.stat().st_mode & 0o777, 0o600)
                self.assertEqual(last_good.stat().st_mode & 0o777, 0o600)

    def test_sqlite_ledger_survives_loss_of_primary_and_json_backup(self):
        reports = [{
            "id": "durable", "timestamp": "2026-08-11T00:00:00+00:00",
            "scans": [{"url": "https://durable.example/", "analysis": {}}],
        }]
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "scan_log.json"
            with patch.object(scanner_app, "SCAN_LOG_FILE", primary):
                scanner_app.save_stored_reports(reports, changed_reports=reports)
                last_good, _ = scanner_app.backup_paths(primary)
                primary.write_text("")
                last_good.write_text("")
                restored = scanner_app.load_stored_reports()
                health = scanner_app.archive_storage_health()
        self.assertEqual(restored, reports)
        self.assertEqual(health["database"], "valid")
        self.assertFalse(health["recovery_required"])

    def test_sqlite_archive_retains_more_than_ten_thousand_reports(self):
        reports = [{
            "id": f"report-{index}",
            "timestamp": f"2026-08-11T00:{index // 60 % 60:02d}:{index % 60:02d}+00:00",
            "scans": [],
        } for index in range(10_001)]
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "scan_log.json"
            with patch.object(scanner_app, "SCAN_LOG_FILE", primary):
                scanner_app.save_report_records(reports)
                restored = scanner_app.load_database_reports()
        self.assertIsNotNone(restored)
        self.assertEqual(len(restored), 10_001)

    def test_sqlite_ledger_upserts_manual_report_changes(self):
        report = {
            "id": "reviewed", "timestamp": "2026-08-11T00:00:00+00:00",
            "scans": [{"url": "https://reviewed.example/", "analysis": {
                "manual_review_status": "unchecked",
            }}],
        }
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "scan_log.json"
            with patch.object(scanner_app, "SCAN_LOG_FILE", primary):
                scanner_app.save_stored_reports([report], changed_reports=[report])
                report["scans"][0]["analysis"]["manual_review_status"] = "vulnerable"
                scanner_app.save_stored_reports([report], changed_reports=[report])
                primary.write_text("")
                last_good, _ = scanner_app.backup_paths(primary)
                last_good.write_text("")
                restored = scanner_app.load_stored_reports()
        self.assertEqual(
            restored[0]["scans"][0]["analysis"]["manual_review_status"],
            "vulnerable",
        )

    def test_frontend_pauses_and_requeues_on_storage_refusal(self):
        source = (scanner_app.BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("response.status === 503 || response.status === 507", source)
        self.assertIn("if (!receivedResponse || retryableStorageFailure)", source)
        self.assertIn("setQueuePaused(true)", source)

    def test_frontend_queue_has_no_fixed_client_limit(self):
        source = (scanner_app.BASE_DIR / "static" / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("MAX_QUEUE_TARGETS", source)
        self.assertNotIn("live queue can contain at most", source)

    def test_queue_uses_last_good_backup_after_primary_corruption(self):
        state = {
            "version": 1, "pending": ["https://queued.example/"], "paused": True,
            "concurrency": 6, "authorized": True, "run_wordpress_checks": False,
            "saved_at": "2026-08-10T12:00:00+00:00", "client_saved_at": None,
        }
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "queue_state.json"
            with patch.object(scanner_app, "QUEUE_STATE_FILE", primary):
                scanner_app.save_queue_state(state)
                primary.write_text("")
                restored = scanner_app.load_queue_state()
        self.assertEqual(restored["pending"], ["https://queued.example/"])
        self.assertTrue(restored["paused"])

    def test_scan_is_blocked_before_network_work_when_archive_needs_recovery(self):
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "scan_log.json"
            primary.write_text("")
            with patch.object(scanner_app, "SCAN_LOG_FILE", primary), \
                 patch.object(scanner_app, "scan_target") as scan_target:
                with scanner_app.app.test_client() as client:
                    response = client.post("/api/scan", json={
                        "urls": ["example.com"], "authorized": True,
                    })
        self.assertEqual(response.status_code, 503)
        self.assertTrue(response.get_json()["storage"]["recovery_required"])
        scan_target.assert_not_called()

    def test_history_and_storage_apis_expose_durability_state(self):
        with TemporaryDirectory() as directory:
            primary = Path(directory) / "scan_log.json"
            with patch.object(scanner_app, "SCAN_LOG_FILE", primary):
                with scanner_app.app.test_client() as client:
                    history = client.get("/api/history?limit=1")
                    storage = client.get("/api/storage")
        self.assertIn("storage", history.get_json())
        self.assertEqual(storage.status_code, 200)
        self.assertIn("writes_allowed", storage.get_json())

    def test_fast_scan_assigns_lead_id_and_marks_wordpress_not_run(self):
        def fake_tool(name, _url):
            return {
                "name": name, "command": name, "ok": True, "exit_code": 0,
                "error": None, "expected_miss": False, "duration": 0.01, "output": "",
            }

        with patch.object(scanner_app, "run_tool", side_effect=fake_tool):
            scan = scanner_app.scan_target("https://example.com/", run_wordpress_checks=False)
        self.assertRegex(scan["lead_id"], r"^[0-9a-f]{12}$")
        self.assertFalse(scan["analysis"]["wordpress_checks_enabled"])
        self.assertEqual(scan["analysis"]["wordpress_check_status"], "not_run")

    def test_adds_only_unchecked_leads_to_wordpress_queue(self):
        targets = [{
            "lead_id": "lead-fast", "url": "https://example.com/",
            "analysis": {"wordpress_checks_enabled": False},
        }, {
            "lead_id": "lead-full", "url": "https://full.example/",
            "analysis": {"wordpress_checks_enabled": True},
        }]
        state = {"version": 1, "pending": [], "saved_at": None}
        with patch.object(scanner_app, "load_stored_reports", return_value=[]), \
             patch.object(scanner_app, "latest_stored_targets", return_value=targets), \
             patch.object(scanner_app, "load_wordpress_queue_state", return_value=state), \
             patch.object(scanner_app, "save_wordpress_queue_state") as save_queue:
            with scanner_app.app.test_client() as client:
                response = client.post("/api/wordpress-queue", json={
                    "lead_ids": ["lead-fast", "lead-full"],
                })
        data = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["added"], ["lead-fast"])
        self.assertEqual(data["skipped"][0]["reason"], "WordPress check already ran")
        self.assertEqual(state["pending"], [{"lead_id": "lead-fast", "url": "https://example.com/"}])
        save_queue.assert_called_once()

    def test_wordpress_queue_accepts_more_than_ten_thousand_leads(self):
        lead_ids = [f"lead-{index}" for index in range(10_001)]
        targets = [{
            "lead_id": lead_id,
            "url": f"https://client-{index}.example/",
            "analysis": {"wordpress_checks_enabled": False},
        } for index, lead_id in enumerate(lead_ids)]
        state = {"version": 1, "pending": [], "saved_at": None}
        with patch.object(scanner_app, "load_stored_reports", return_value=[]), \
             patch.object(scanner_app, "latest_stored_targets", return_value=targets), \
             patch.object(scanner_app, "load_wordpress_queue_state", return_value=state), \
             patch.object(scanner_app, "save_wordpress_queue_state") as save_queue:
            with scanner_app.app.test_client() as client:
                response = client.post("/api/wordpress-queue", json={"lead_ids": lead_ids})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["count"], 10_001)
        save_queue.assert_called_once()

    def test_running_wordpress_queue_preserves_lead_id_and_removes_committed_item(self):
        state = {"version": 1, "pending": [{
            "lead_id": "lead-fast", "url": "https://example.com/",
        }], "saved_at": None}
        upgraded = {"lead_id": "temporary", "url": "https://example.com/", "results": {}, "analysis": {
            "reachable": True, "risk_score": 12, "wordpress_checks_enabled": True,
            "wordpress_check_status": "complete", "wordpress_detected": True,
            "wordpress_versions": ["6.9.4"], "vulnerable_plugins": [],
            "potentially_vulnerable_themes": [], "xmlrpc_accessible": False,
            "unshielded": False,
        }}
        with patch.object(scanner_app, "archive_storage_health", return_value={"recovery_required": False}), \
             patch.object(scanner_app, "load_wordpress_queue_state", return_value=state), \
             patch.object(scanner_app, "scan_target", return_value=upgraded) as scan_target, \
             patch.object(scanner_app, "store_scan_report", return_value={
                 "id": "report-new", "timestamp": "2026-08-11T00:00:00+00:00",
             }) as store_report, \
             patch.object(scanner_app, "save_wordpress_queue_state") as save_queue:
            with scanner_app.app.test_client() as client:
                response = client.post("/api/wordpress-queue/run-next", json={"authorized": True})
        data = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(data["lead_id"], "lead-fast")
        self.assertEqual(data["scan"]["lead_id"], "lead-fast")
        self.assertEqual(state["pending"], [])
        scan_target.assert_called_once_with("https://example.com/", run_wordpress_checks=True)
        self.assertEqual(store_report.call_args.args[0][0]["lead_id"], "lead-fast")
        save_queue.assert_called_once()


if __name__ == "__main__":
    unittest.main()
