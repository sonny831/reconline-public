# Reconline server and setup attack-compatibility guide

Catalog date: 2026-08-09

This document explains what Reconline can establish from an authorized external
scan, which server/version advisories are correlated, and which deployment facts
still require configuration review or a controlled staging test.

## Meaning of statuses

| Status | Meaning |
|---|---|
| Affected | An exact disclosed server version and the advisory's required externally visible protocol both match. |
| Version match / setup review | The version is in a request-smuggling advisory range, but the required module, proxy route, or back-end behavior is not externally proven. |
| Review required | Safe prerequisite checks found a compatible surface or could not rule it out. This is not a vulnerability confirmation. |
| Required protocol not compatible | A dedicated negotiation completed and did not negotiate the protocol required by that attack. |
| Not affected | The exact disclosed version is outside the cataloged version range. This does not cover unrelated vulnerabilities or vendor backports. |
| Not confirmed | Evidence is missing or a safe probe failed. It must never be interpreted as safe. |

Reconline never sends a denial-of-service payload or a request-smuggling prefix.
CL.0 confirmation requires a setup request and follow-up request on a reused
connection. That can poison a shared front-end/back-end connection, so production
validation is deliberately left as `not performed` and should be done only in an
isolated staging environment.

## Safe evidence collected for every fresh scan

- Exact externally disclosed server banner, product, and version, with evidence source.
- Forced HTTP/1.1 negotiation.
- HTTP/2 ALPN/upgrade negotiation with fallback recorded explicitly.
- Direct HTTP/3-only negotiation, kept distinct from an `Alt-Svc` advertisement.
- CDN/WAF and proxy-chain signals from WappalyzerGo, wafw00f, and response headers
  such as `Via`, `X-Cache`, `X-Served-By`, `X-Varnish`, `CF-Ray`, and Envoy timing.
- Client-facing `Connection: close` evidence.
- Whether the externally visible protocol prerequisite for each attack is confirmed,
  negative, or unknown.
- Every prerequisite that remains unobservable: back-end protocol, HTTP/2 downgrade,
  back-end connection reuse, request-body consumption, parser agreement, and
  early-response gadgets.

## CL.0 and request-desynchronization variants

| Variant | External protocol | Required setup | Reconline result |
|---|---|---|---|
| CL.0 | HTTP/1.x | Front end honors Content-Length; back end treats the body length as zero; connection reuse or tunnelling path | Protocol and chain evidence; body consumption and reuse remain review items. |
| 0.CL | HTTP/1.x | Front end treats length as zero; back end honors Content-Length; early-response gadget or double desync | Protocol evidence; parser behavior and early response remain untested. |
| CL.TE / TE.CL / TE.TE | HTTP/1.x | Multi-hop chain with inconsistent HTTP/1 framing parsers | Protocol/chain evidence; parser disagreement remains untested. |
| H2.0 | HTTP/2 externally | Front end downgrades to HTTP/1; back end treats body length as zero | HTTP/2 compatibility is tested; downgrade and back-end behavior remain unknown. |
| H2.CL / H2.TE | HTTP/2 externally | Unsafe HTTP/2-to-HTTP/1 header reconstruction | HTTP/2 compatibility is tested; upstream reconstruction is a configuration review. |
| Client-side desync | Usually HTTP/1.x | Browser-compatible request, ignored body, reusable client connection | Protocol and response connection hints only; browser exploit validation is not run. |
| Pause-based CL.0 | HTTP/1.x | Early response before complete body plus reusable connection | Protocol evidence only; deliberately not timing/desync tested in production. |

Sources: [PortSwigger CL.0 guidance](https://portswigger.net/web-security/request-smuggling/browser/cl-0),
[advanced request-smuggling variants](https://portswigger.net/web-security/request-smuggling/advanced), and
[request-smuggling prevention guidance](https://portswigger.net/web-security/request-smuggling).

## Server and setup guidance

| Disclosed server | Version-specific checks | Setup-dependent review |
|---|---|---|
| Apache HTTP Server | CVE-2023-25690 (2.4.0–2.4.55), CVE-2022-36760 (through 2.4.54), CVE-2022-26377 (through 2.4.53), CVE-2021-33193 (2.4.17–2.4.48), CVE-2016-8743 (cataloged affected 2.4.0–2.4.23); plus the HTTP/2 DoS catalog | Confirm mod_proxy, RewriteRule/ProxyPassMatch substitution, AJP, HTTP/2-to-HTTP/1 forwarding, cache, and strict parser configuration. |
| nginx / OpenResty | HTTP/2 Bomb range and nginx HTTP/2 resource-exhaustion advisories | No blanket CL.0 version claim. Review upstream proxying, request buffering, HTTP/2 downgrade, back-end parser, keep-alive reuse, and cache behavior. |
| HAProxy | CVE-2021-40346 branch ranges and CVE-2023-40225 branch ranges | Confirm HTX/legacy mode, duplicate or empty Content-Length rejection, back-end compliance, and upstream protocol. |
| Envoy | Envoy HTTP/2 DoS advisories in the local catalog | Review HTTP/2-to-HTTP/1 codec conversion, header normalization, upstream protocol, connection pooling, filters, and routes. No generic CL.0 version assertion is made. |
| Microsoft IIS | HTTP/2 Bomb research/setup review | Review Windows build/patch state, ARR or other reverse proxy layers, request-body consumption on redirects/static/error endpoints, and connection reuse. |
| Caddy | Generic protocol and desync-prerequisite review | Review reverse_proxy upstream protocol, header normalization, and back-end behavior. No generic affected-version assertion is made. |
| LiteSpeed | Generic protocol and desync-prerequisite review | Review proxy/cache layers, request-body consumption, HTTP/2 downgrade, and connection reuse. No generic affected-version assertion is made. |
| Pingora / Cloudflare edge | HTTP/2 Bomb research/setup review | Review the deployed Pingora build, HTTP/2 codec limits, upstream protocol conversion, and connection pooling. Public headers normally cannot reveal the origin implementation. |
| Varnish | Generic request-chain review | Review VCL normalization, cache/proxy topology, back-end parser behavior, and connection reuse. No generic affected-version assertion is made. |
| Traefik | Generic request-chain review | Review entrypoint protocol, upstream scheme, middleware normalization, and connection pooling. No generic affected-version assertion is made. |
| Unknown or hidden server | No version-based assertion | Protocol, CDN/WAF, and proxy-header evidence is retained, but product-specific conclusions remain unknown. |

Apache ranges and setup requirements come from the
[Apache HTTP Server security advisories](https://httpd.apache.org/security/vulnerabilities_24.html?cve=title).
HAProxy ranges come from the vendor advisories for
[CVE-2021-40346](https://www.haproxy.com/blog/september-2021-duplicate-content-length-header-fixed) and
[CVE-2023-40225](https://www.haproxy.com/blog/august-2023-cve-2023-40225-empty-content-length-header-vulnerability-fixed).

### Exact request-desynchronization version catalog

| Server/version | Advisory | Protocol | Additional setup that must be confirmed | Fixed in |
|---|---|---|---|---|
| Apache 2.4.0–2.4.55 | CVE-2023-25690 | HTTP/1.x | `mod_proxy` plus a `RewriteRule` or `ProxyPassMatch` that reinserts user-controlled request-target data | 2.4.56 |
| Apache 2.4.0–2.4.54 | CVE-2022-36760 | HTTP/1.x | `mod_proxy_ajp` forwarding to an AJP back end | 2.4.55 |
| Apache 2.4.0–2.4.53 | CVE-2022-26377 | HTTP/1.x | `mod_proxy_ajp` forwarding to an AJP back end | 2.4.54 |
| Apache 2.4.17–2.4.48 | CVE-2021-33193 | HTTP/2 externally | HTTP/2 front end with `mod_proxy` forwarding | 2.4.49 |
| Apache 2.4.0–2.4.23 | CVE-2016-8743 | HTTP/1.x | Proxy/application-server chain and unsafe whitespace parsing configuration | Strict defaults in 2.4.25 |
| HAProxy 2.0.0–2.0.24, 2.2.0–2.2.16, 2.3.0–2.3.13, 2.4.0–2.4.3 | CVE-2021-40346 | HTTP/1.x | Duplicate `Content-Length` parsing in a proxy chain | 2.0.25 / 2.2.17 / 2.3.14 / 2.4.4 |
| HAProxy 2.0.0–2.0.32, 2.2.0–2.2.30, 2.4.0–2.4.23, 2.6.0–2.6.14, 2.7.0–2.7.9, 2.8.0–2.8.1 | CVE-2023-40225 | HTTP/1.x | HTX mode plus a non-compliant back end that treats empty `Content-Length` as zero | 2.0.33 / 2.2.31 / 2.4.24 / 2.6.15 / 2.7.10 / 2.8.2 |

A version match in this table is never sufficient on its own. Reconline records
the version and required external protocol, then leaves the module, route,
upstream parser, and connection behavior as explicit unverified requirements.

## Denial-of-service version and setup catalog

| Server/version or setup | Attack | Required protocol | Result rule / fixed in |
|---|---|---|---|
| Apache 2.4.17–2.4.67 | HTTP/2 Bomb, CVE-2026-49975 | HTTP/2 | Affected only with confirmed HTTP/2; fixed in Apache 2.4.68 / mod_h2 2.0.41. |
| Apache 2.4.17–2.4.58 | HTTP/2 CONTINUATION Flood, CVE-2024-27316 | HTTP/2 | Fixed in 2.4.59. |
| Apache 2.4.55–2.4.57 | HTTP/2 Slowloris-style window stall, CVE-2023-43622 | HTTP/2 | Fixed in 2.4.58. |
| Apache 2.4.17–2.4.57 | HTTP/2 reset memory exhaustion, CVE-2023-45802 | HTTP/2 | Fixed in 2.4.58. |
| Apache 2.4.26–2.4.63 with `mod_proxy_http2` | Assertion DoS, CVE-2025-49630 | HTTP/2 | Module/setup review required; fixed in 2.4.64. |
| nginx before 1.29.8 | HTTP/2 Bomb class | HTTP/2 | Affected only with confirmed HTTP/2; fixed in 1.29.8 according to the catalog source. |
| nginx 1.9.5–1.16.0 or 1.17.0–1.17.2 | Data Dribble CVE-2019-9511, Resource Loop CVE-2019-9513, Zero-Length Headers CVE-2019-9516 | HTTP/2 | Fixed in 1.16.1 or 1.17.3. |
| nginx 1.9.5–1.14.0 or 1.15.0–1.15.5 | HTTP/2 memory/CPU DoS, CVE-2018-16843 / CVE-2018-16844 | HTTP/2 | Fixed in 1.14.1 or 1.15.6. |
| Envoy through 1.35.10; 1.36.0–1.36.6; 1.37.0–1.37.2; 1.38.0 | HTTP/2 HPACK amplification, CVE-2026-47774 | HTTP/2 | Fixed in 1.35.11 / 1.36.7 / 1.37.3 / 1.38.1 / 1.39+. |
| Pingora or IIS with unknown/hidden build | HTTP/2 Bomb research setup | HTTP/2 | Configuration/build review only; no affected label without an exact cataloged build. |
| Apache, nginx, Envoy, IIS, Pingora, Caddy, or LiteSpeed | HTTP/2 Rapid Reset, CVE-2023-44487 | HTTP/2 | Vendor/library patch and traffic-control review; banner alone is insufficient. |
| Apache, nginx, Envoy, IIS, Pingora, Caddy, LiteSpeed, or OpenResty | Slowloris / slow HTTP headers | HTTP/1.x | Header/body timeouts, connection limits, worker model, and edge protection must be reviewed. |

The denial-of-service rows are sourced from the
[Apache advisory catalog](https://httpd.apache.org/security/vulnerabilities_24.html?cve=title),
[nginx advisories](https://nginx.org/en/security_advisories.html),
[Envoy security advisory](https://github.com/envoyproxy/envoy/security/advisories/GHSA-22m2-hvr2-xqc8),
and [CISA Rapid Reset guidance](https://www.cisa.gov/news-events/alerts/2023/10/10/http2-rapid-reset-vulnerability-cve-2023-44487).

## Evidence needed before calling request desynchronization vulnerable

1. The required client-facing protocol must be confirmed, not inferred from an
   advertisement or another hostname.
2. A multi-hop front-end/back-end chain or tunnelling route must exist.
3. The two relevant parsers must disagree about request framing or body length.
4. The required HTTP/2-to-HTTP/1 downgrade, early-response behavior, or ignored
   request body must be confirmed for the specific route.
5. The relevant connection must be reused, unless the documented variant is a
   tunnelling technique that does not depend on reuse.
6. For a version advisory, its named module/mode/route and upstream behavior must
   also be present.
7. A controlled same-connection follow-up must demonstrate that the next request
   is influenced. This final step is deliberately not performed against live
   targets by Reconline.

Until every applicable item is established, the app reports `review required` or
`version match / setup review`; it does not report an exploit-confirmed result.

## Export interpretation

The detailed CSV has one row per URL and separates:

- disclosed server/version;
- confirmed protocol compatibility;
- proxy-chain evidence;
- version advisory matches;
- CL.0/desync variants still requiring review;
- missing/unobservable prerequisites;
- DoS advisory status;
- scan completion and manual validation state.

The filtered URL text export intentionally remains one URL per line. Use the
detailed CSV when assessment state and evidence are required.
