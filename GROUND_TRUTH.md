# GROUND_TRUTH — exposure-audit-plugin

What this repository actually does, component by component, with claim
states. Written 2026-12-03 from the code on `main` (Lockdown Phase 1.1).
Claim states: **PROVEN** · **PARTIAL** · **SCAFFOLDED** · **ABSENT** ·
**CONTRADICTED**.

**What this is:** the Savage AI Studios **External Exposure Audit**
packaged for distribution: a stdlib-only Python audit engine, an MCP
server that exposes it as a single scoped tool, a Grok plugin manifest,
a slash-command definition, and an agent skill. The audit is
external-only — everything it reports is what any adversary can already
see about a domain; it uses no credentials and no privileged access.
This repo is the free/self-serve front end of the Exposure Audit
service (the paid, proven-intake offer on the canonical Stripe account
is a separate surface; the estate's Lane 8 plan pairs the two as a
funnel).

## Components

| Component | State |
|---|---|
| `scripts/exposure_audit.py` — the audit engine | **PROVEN — run end-to-end 2026-12-03** against the studio's own domain (savageaistudios.com), producing a complete findings report (4 findings: HIGH no-DMARC, MEDIUM SPF softfail, MEDIUM missing HTTP security headers, LOW no CAA, plus a positives section). From code: DNS TXT lookups (SPF, plus the `_dmarc` DMARC policy), MX, and CAA via DNS-over-HTTPS (dns.google), SPF posture classification, TLS handshake/certificate inspection (issuer, protocol, verification), HTTP security-header checks on the apex and the `www` host, certificate-transparency subdomain enumeration via crt.sh with a live probe of each discovered subdomain, and exposed-file probes over a fixed classic-path list (`/.git/HEAD`, `/.env`, `/server-status`, `/api/docs`, `/swagger`, `/wp-admin/`, `/robots.txt`, `/sitemap.xml`). Findings are ranked HIGH/MEDIUM/LOW, each with a fix; output is Markdown or JSON (`--json`). Standard library only; Python 3.10+. |
| `mcp_server.py` — MCP server | **PROVEN — handshake verified 2026-12-03.** A stdio JSON-RPC server (protocol `2024-11-05`) exposing exactly one tool, `run_exposure_audit(domain)`, which calls the engine and returns the Markdown report. Verified live from this tree: `initialize` and `tools/list` respond correctly. No shell access, no filesystem access beyond its own scripts directory, no credentials; network egress is only the audited domain (and its CT subdomains), crt.sh, and the DoH resolver. |
| `.grok-plugin/plugin.json` + `.mcp.json` | **PROVEN as manifests.** Grok plugin metadata (name `savage-exposure-audit`, version 1.0.0, MIT, author/homepage Savage AI Studios) and the MCP server registration (`python3 ${CLAUDE_PLUGIN_ROOT}/mcp_server.py`). |
| `commands/exposure-audit.md` | **PROVEN as a definition.** A slash-command wrapper that runs the audit on its argument. |
| `skills/savage-exposure-audit/SKILL.md` | **PROVEN as a document.** The agent skill: authorization first (only audit domains the user owns or is authorized to assess — ask if unclear), MCP tool preferred with the direct-engine fallback, the check list, and presentation discipline (report as-is, ranked, no added findings, no softened severities, point-in-time caveat). |

## How to verify

```sh
python3 scripts/exposure_audit.py <a domain you own>          # full Markdown report
python3 scripts/exposure_audit.py <domain> --json             # machine-readable
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
              '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | python3 mcp_server.py
# → initialize result + the single run_exposure_audit tool definition
```

## What is NOT true

- **This is not a vulnerability scanner.** No port scanning, no
  credentialed checks, no exploitation, no breach-database lookups —
  the engine's own report states what was not run. It reads a domain's
  public posture (DNS, mail auth, TLS, headers, CT logs, classic
  exposed paths) and nothing more.
- **A clean report is not a clean bill of health.** Findings are
  point-in-time observations of externally visible configuration; the
  audit says nothing about application security, internal posture, or
  anything behind authentication.
- **The plugin is not a revenue path by itself.** This repo is free
  distribution (public, MIT). The paid Exposure Audit is a separate
  service offer; nothing in this tree takes payment or delivers the
  paid engagement. Since the funnel packaging (2026-12-03), the
  engine's report ends with a call-to-action pointing at the paid
  audit's canonical checkout link; the handoff is the checkout's
  `domain_or_url_to_review` field, which takes the same domain the
  plugin scanned.
- **There is no CI in this repo.** A regression suite now exists
  (`tests/test_exposure_audit.py`, stdlib `unittest`, 26 tests, all
  passing 2026-12-09) covering the verdict-accuracy fixes of that date:
  SPF terminal-mechanism grading (`+all` is a HIGH permissive finding,
  never "strict"), the CT subdomain filter (only the domain and its true
  subdomains are probed — look-alike domains are excluded), exposed-file
  content signatures plus a catch-all baseline (a uniform 200 is not an
  exposure), and the failure-vs-absence contract (a failed lookup raises
  `LookupFailed` and the check is reported under "Could not verify"
  instead of producing a finding). The engine's earlier proof is the
  2026-12-03 live run recorded above and the MCP handshake.
