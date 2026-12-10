#!/usr/bin/env python3
"""External Exposure Audit — standalone engine (Savage AI Studios).

External only — everything here is what any adversary can see:
  DNS TXT (SPF + DMARC), MX and CAA lookups · SPF posture · certificate-
  transparency subdomain enumeration (crt.sh) with live probes of each ·
  TLS handshake (protocol, issuer, verification) · HTTP security headers
  on the origin and the www host · exposed-file probes
  (/.git/HEAD, /.env, /server-status, /api/docs, /swagger, /wp-admin/,
  robots.txt, sitemap.xml).

This is the same audit engine Savage AI Studios runs for its External
Exposure Audit product, packaged to run locally. Python 3.10+, standard
library only. No credentials, no telemetry: the only network traffic is
to the audited domain (and its CT-discovered subdomains), crt.sh, and a
public DNS-over-HTTPS resolver.

No port scanning, no credentialed access, no breach-database lookups.
Only audit domains you own or are authorized to assess.
"""
import argparse
import hashlib
import json
import re
import secrets
import socket
import ssl
import subprocess
import sys
import urllib.parse
import urllib.request


class LookupFailed(Exception):
    """A lookup could not be completed (resolver/network/service failure).

    Raised instead of returning an empty result, so a scanner-side failure
    is never reported as if the audited domain lacked the record. Callers
    record the affected check as unverified ("could not verify") rather
    than emitting a finding about a domain they never actually saw.
    """

PAID_AUDIT_URL = "https://buy.stripe.com/8x214m6hudsQ1YC95u4Ni1j"
PAID_AUDIT_CTA = """
## Next step — the full audit, performed for you

This scan is the free, outside-only view. The **Savage External Exposure Audit** ($199, one-time) is the same surface read by a human and delivered as a written report: your internet-facing service inventory, prioritized findings with evidence, and remediation guidance, with a 30-day recheck included.

Order it here: {url}
At checkout, enter `{domain}` in the **Domain or URL to review** field — the same target you just scanned — so the audit starts from the right asset.
"""
USER_AGENT = "SavageExposureAudit/1.0 (+https://savageaistudios.com)"
SECURITY_HEADERS = ["strict-transport-security", "content-security-policy",
                    "x-frame-options", "x-content-type-options", "referrer-policy"]
PROBES = ["/.git/HEAD", "/.env", "/server-status", "/api/docs", "/swagger",
          "/wp-admin/", "/robots.txt", "/sitemap.xml"]
DOH_ENDPOINT = "https://dns.google/resolve"


def dns_query(name: str, rtype: str) -> list[str]:
    """Resolve via DNS-over-HTTPS (stdlib only, works on any platform).

    Returns the (possibly empty) list of answers. An empty list means the
    resolver answered and there were no records. Raises LookupFailed when
    the lookup itself could not be completed or the resolver reported a
    failure — failure is never disguised as absence.
    """
    url = DOH_ENDPOINT + "?" + urllib.parse.urlencode(
        {"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                               "Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read())
    except Exception as e:
        raise LookupFailed(f"DNS-over-HTTPS query for {name} ({rtype}) failed: {e}") from e
    status = data.get("Status", 0)
    if status not in (0, 3):  # 0 = NOERROR, 3 = NXDOMAIN (a real answer: no such name)
        raise LookupFailed(
            f"DNS-over-HTTPS query for {name} ({rtype}) returned resolver status {status}")
    out = []
    for ans in data.get("Answer", []) or []:
        raw = str(ans.get("data", "")).strip()
        if rtype == "TXT":
            # DoH returns TXT as quoted segments; join them.
            out.append("".join(re.findall(r'"([^"]*)"', raw)) or raw.strip('"'))
        elif rtype == "MX":
            parts = raw.split(None, 1)
            out.append(parts[1] if len(parts) == 2 else raw)
        else:
            out.append(raw)
    return out


def http_get(url: str, timeout: int = 15):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read(2048)
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, b""
    except Exception as e:
        return None, {"error": str(e)}, b""


def tls_info(host: str) -> dict:
    """TLS handshake via stdlib ssl; fall back to curl if available."""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=15) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                issuer = ""
                for rdn in cert.get("issuer", ()):  # ((('O','X'),), ...)
                    for key, val in rdn:
                        if key == "organizationName":
                            issuer = val
                return {"version": tls.version() or "?",
                        "issuer": issuer or "?",
                        "verified": True}
    except Exception:
        pass
    try:
        out = subprocess.run(
            ["curl", "-sv", "--max-time", "20", f"https://{host}/", "-o", "/dev/null"],
            capture_output=True, text=True, timeout=30)
        err = out.stderr
        m = re.search(r"SSL connection using (TLSv[0-9.]+)", err)
        iss = re.search(r"issuer: [^\n]*?O=([^;\n]+)", err)
        if m and "SSL certificate verify ok" in err:
            return {"version": m.group(1),
                    "issuer": iss.group(1).strip() if iss else "?",
                    "verified": True}
        return {"verified": False,
                "error": (err.strip().splitlines() or ["TLS handshake failed"])[-1]}
    except Exception as e:
        return {"verified": False, "error": str(e)}


def ct_subdomains(domain: str) -> list[str]:
    """Enumerate names for `domain` from certificate-transparency logs.

    Only the domain itself and its true subdomains are kept: a name must
    equal the domain or end with "." + domain. A bare suffix match would
    admit strangers' domains (notexample.com, evil-example.com) that the
    audit would then probe — traffic to third parties the user never
    named. Raises LookupFailed when crt.sh cannot be reached/parsed.
    """
    try:
        req = urllib.request.Request(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=30) as resp:
            rows = json.loads(resp.read())
    except Exception as e:
        raise LookupFailed(f"certificate-transparency lookup for {domain} failed: {e}") from e
    names = set()
    for r in rows:
        for n in r.get("name_value", "").splitlines():
            n = n.strip().lstrip("*.").lower()
            if n == domain or n.endswith("." + domain):
                names.add(n)
    return sorted(names)


_SPF_MECHANISM = re.compile(
    r"^[+\-~?]?(include:|exists:|ip4:|ip6:|a([:/]|$)|mx([:/]|$)|ptr([:/]|$))")


def classify_spf(record: str) -> dict:
    """Grade an SPF record by its terminal mechanism (RFC 7208).

    Returns a dict with:
      verdict   — "strict" (-all), "softfail" (~all), "neutral" (?all),
                  "permissive" (+all, the default qualifier), "redirect"
                  (no `all`; a redirect= modifier delegates the policy), or
                  "no-terminal" (mechanisms but nothing that decides
                  unmatched senders — and a record with no mechanisms at
                  all is reported the same way, it authorizes nothing and
                  decides nothing).
      qualifier — the qualifier on the terminal `all`, if any.
      redirect  — the redirect= target, if any.
      mechanisms — count of sender mechanisms seen.
    """
    terminal = None
    redirect = None
    mechanisms = 0
    for tok in record.split()[1:]:  # first token is "v=spf1"
        low = tok.lower()
        if low.startswith("redirect="):
            redirect = tok.split("=", 1)[1]
            continue
        if "=" in tok:  # other modifiers (exp=, etc.) decide nothing here
            continue
        m = re.fullmatch(r"([+\-~?])?all", low)
        if m:
            terminal = m.group(1) or "+"  # bare "all" defaults to "+all"
            mechanisms += 1
            continue
        if _SPF_MECHANISM.match(low):
            mechanisms += 1
    if terminal == "-":
        verdict = "strict"
    elif terminal == "~":
        verdict = "softfail"
    elif terminal == "?":
        verdict = "neutral"
    elif terminal == "+":
        verdict = "permissive"
    elif redirect:
        verdict = "redirect"
    else:
        verdict = "no-terminal"
    return {"verdict": verdict, "qualifier": terminal,
            "redirect": redirect, "mechanisms": mechanisms}


def _git_head_exposed(body: bytes) -> bool:
    """A real /.git/HEAD is `ref: refs/...` or a bare commit SHA — not HTML."""
    text = body.decode("utf-8", "ignore").strip()
    if not text or text.startswith("<"):
        return False
    first = text.splitlines()[0].strip()
    return first.startswith("ref: refs/") or bool(
        re.fullmatch(r"[0-9a-f]{40,64}", first))


def _env_exposed(body: bytes) -> bool:
    """A real /.env parses as KEY=value lines — an HTML shell does not."""
    text = body.decode("utf-8", "ignore")
    if text.lstrip().startswith("<"):
        return False
    return any(re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", line.strip())
               for line in text.splitlines())


def _tls_failure_is_cert_error(tls: dict) -> bool:
    """True when the TLS failure is evidence about the certificate itself
    (expired / wrong host / untrusted chain) rather than the scanner simply
    being unable to reach the host."""
    err = str(tls.get("error", "")).lower()
    return "certificate" in err or "hostname" in err or "self-signed" in err \
        or "self signed" in err


def normalize_domain(raw: str) -> str:
    domain = re.sub(r"^https?://", "", str(raw or "")).split("/")[0].strip().lower()
    if not domain or not re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", domain) or "." not in domain:
        raise ValueError(f"not a valid domain: {raw!r}")
    return domain


def audit_domain(raw: str) -> dict:
    """Run the full external battery. Returns findings + a Markdown report."""
    domain = normalize_domain(raw)

    findings: list[tuple[str, str, str]] = []  # (severity, title, detail)
    positives: list[str] = []
    unverified: list[tuple[str, str]] = []  # (check, reason) — could not verify

    try:
        dmarc = dns_query(f"_dmarc.{domain}", "TXT")
        dmarc_txt = " ".join(dmarc)
        if not dmarc_txt.startswith("v=DMARC1"):
            findings.append(("HIGH", "No DMARC record",
                             f"`_dmarc.{domain}` returns no DMARC policy. Without DMARC there is no "
                             "policy for failed mail and no reporting address — anyone can send mail "
                             f"claiming to be from {domain}. Fix: publish `_dmarc` TXT with "
                             "`v=DMARC1; p=none; rua=mailto:<your mailbox>`, then step to quarantine/reject."))
    except LookupFailed as e:
        unverified.append(("DMARC record", str(e)))

    try:
        txts = dns_query(domain, "TXT")
        spf = next((t for t in txts if t.startswith("v=spf1")), "")
        if not spf:
            findings.append(("HIGH", "No SPF record", "No `v=spf1` TXT record — no sender policy at all."))
        else:
            grade = classify_spf(spf)
            verdict = grade["verdict"]
            if verdict == "strict":
                positives.append(f"SPF present and strict (`-all`): `{spf}`")
            elif verdict == "softfail":
                findings.append(("MEDIUM", "SPF ends in softfail (`~all`)",
                                 f"SPF is `{spf}`. A softfail tells receivers 'probably not legitimate, "
                                 "deliver anyway.' Fix: once DMARC reports confirm the real senders, "
                                 "change `~all` to `-all`."))
            elif verdict == "permissive":
                findings.append(("HIGH", "SPF is permissive (`+all`)",
                                 f"SPF is `{spf}`. `+all` authorizes every server on Earth to send "
                                 f"mail as {domain} — the record exists but protects nothing. Fix: list "
                                 "the real senders as mechanisms and end the record with `-all`."))
            elif verdict == "neutral":
                findings.append(("MEDIUM", "SPF is neutral (`?all`)",
                                 f"SPF is `{spf}`. `?all` declares no position on other senders, so "
                                 "receivers get no signal to reject forgeries. Fix: once DMARC reports "
                                 "confirm the real senders, change `?all` to `-all`."))
            elif verdict == "redirect":
                positives.append(
                    f"SPF delegates via `redirect={grade['redirect']}`: `{spf}` — the terminal "
                    "policy lives in the target record and was not graded here.")
            else:  # no-terminal
                findings.append(("MEDIUM", "SPF has no terminal `all` mechanism",
                                 f"SPF is `{spf}`. With no `all` mechanism and no `redirect=`, the "
                                 "record gives receivers no decision for senders it does not list. "
                                 "Fix: end the record with `-all` once the real senders are listed."))
    except LookupFailed as e:
        unverified.append(("SPF record", str(e)))

    status, headers, _ = http_get(f"https://{domain}/")
    www_status, www_headers, _ = http_get(f"https://www.{domain}/")
    if status is None:
        unverified.append(("HTTP security headers (apex and www)",
                           f"the site origin could not be reached: {headers.get('error', 'no response')}"))
    else:
        missing = [h for h in SECURITY_HEADERS if h not in headers]
        present = [h for h in SECURITY_HEADERS if h in headers]
        for h in present:
            positives.append(f"Security header present: {h}")
        if missing:
            findings.append(("MEDIUM", "Missing HTTP security headers on the site origin",
                             "Missing: " + ", ".join(missing) + ". Fix: add them in the hosting "
                             "project config; CSP can start report-only."))
        www_server = www_headers.get("server", "")
        apex_server = headers.get("server", "")
        if www_status and www_server and apex_server and www_server != apex_server:
            findings.append(("MEDIUM", "Split hosting between apex and www",
                             f"www answers with server `{www_server}` and the apex with "
                             f"`{apex_server}` — two platforms, two configurations, one public face. "
                             "Fix: pick one host of record and point www at it as a clean redirect."))

    tls = tls_info(domain)
    if tls.get("verified"):
        positives.append(f"TLS is modern: {tls.get('version')}, issuer {tls.get('issuer')}, verification clean")
    elif _tls_failure_is_cert_error(tls):
        findings.append(("HIGH", "TLS problem", f"Handshake/verification failed: {tls.get('error')}"))
    else:
        unverified.append(("TLS handshake",
                           f"the handshake could not be completed: {tls.get('error')}"))

    try:
        subs = ct_subdomains(domain)
    except LookupFailed as e:
        subs = []
        unverified.append(("Certificate-transparency subdomain enumeration", str(e)))
    sub_lines = []
    for sub in subs:
        if sub == domain:
            continue
        s, _, _ = http_get(f"https://{sub}/", timeout=8)
        sub_lines.append(f"- `{sub}` — HTTP {s if s else 'unreachable'}")
        if s and s >= 500:
            findings.append(("MEDIUM", f"`{sub}` is public, logged, and erroring",
                             f"Certificate-transparency logs advertise `{sub}`; it answers HTTP {s}. "
                             "Fix: finish provisioning it behind authentication or remove its DNS records."))
        if s is None:
            findings.append(("LOW", f"Dangling `{sub}`",
                             "Present in CT logs, unreachable today — a future takeover candidate "
                             "if its target is ever re-registerable. Fix: remove the record if unused."))

    # Exposed-file probes. A bare 200 proves nothing on a catch-all/SPA
    # host, which answers 200 for paths that do not exist — so first take
    # a baseline from a random nonexistent path, then require the body of
    # a sensitive path to match that file's real content signature.
    probe_lines = []
    if status is None:
        unverified.append(("Exposed-file probes",
                           "the site origin could not be reached, so no probe verdict is possible"))
    else:
        baseline_path = "/.savage-baseline-" + secrets.token_hex(6)
        b_status, _, b_body = http_get(f"https://{domain}{baseline_path}", timeout=8)
        baseline_sig = (b_status, hashlib.sha256(b_body).hexdigest()) if b_status == 200 else None
        for probe in PROBES:
            s, _, body = http_get(f"https://{domain}{probe}", timeout=8)
            note = ""
            if probe in ("/.git/HEAD", "/.env") and s == 200:
                if baseline_sig and hashlib.sha256(body).hexdigest() == baseline_sig[1]:
                    note = " (same body as a nonexistent path — catch-all, not an exposure)"
                else:
                    exposed = _git_head_exposed(body) if probe == "/.git/HEAD" else _env_exposed(body)
                    if exposed:
                        findings.append(("HIGH", f"Exposed file: {probe}",
                                         f"{probe} answers 200 publicly and its content matches a real "
                                         f"{probe} file — source/credential exposure. Fix immediately."))
                    else:
                        note = " (200 but content does not match a real file — not counted as exposed)"
            probe_lines.append(f"`{probe}` {s}{note}")
        if not any(f[1].startswith("Exposed file") for f in findings):
            positives.append("No exposed source or credential files: " + " · ".join(probe_lines[:2]) + " not 200")

    try:
        caa = dns_query(domain, "CAA")
        if not caa:
            findings.append(("LOW", "No CAA record",
                             "Any certificate authority may issue for this domain. Fix: publish CAA "
                             "records naming the current issuer only."))
    except LookupFailed as e:
        unverified.append(("CAA record", str(e)))
    try:
        mx = dns_query(domain, "MX")
    except LookupFailed as e:
        mx = []
        unverified.append(("MX records", str(e)))

    rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: rank[f[0]])
    f_md = "\n".join(
        f"### {i+1} — {sev}: {title}\n{detail}\n" for i, (sev, title, detail) in enumerate(findings))
    pos_md = "\n".join(f"- {p}" for p in positives) or "- none recorded"
    unv_md = ""
    if unverified:
        unv_md = "\n## Could not verify\n\n" + \
            "These checks could not be completed (lookup or network failure), so no verdict " \
            "is recorded for them — a missing finding here is not evidence that the domain is fine.\n\n" + \
            "\n".join(f"- **{check}** — {reason}" for check, reason in unverified) + "\n"
    mx_line = ', '.join(mx) if mx else (
        'could not verify' if any(c == "MX records" for c, _ in unverified) else 'none found')
    probes_line = ' · '.join(probe_lines) if probe_lines else 'not run — the site origin could not be reached'
    ct_note = ""
    if any(c.startswith("Certificate-transparency") for c, _ in unverified):
        ct_note = "\n- enumeration could not be completed — see **Could not verify** above"
    md = f"""# External Exposure Audit — {domain}

**Savage AI Studios — External Exposure Audit**
**Subject:** `{domain}`
**Method:** external only — DNS records, certificate-transparency logs, TLS handshake, HTTP response headers, and public file probes. Nothing here required credentials; everything listed is what any adversary can see.

## Executive summary

{len(findings)} findings ({sum(1 for f in findings if f[0]=='HIGH')} high, {sum(1 for f in findings if f[0]=='MEDIUM')} medium, {sum(1 for f in findings if f[0]=='LOW')} low). Worst first below.{f" {len(unverified)} check(s) could not be verified — see the Could not verify section." if unverified else ""}

## Findings, ranked

{f_md}{unv_md}
## Subdomains seen in certificate-transparency logs ({len(subs)})
{ct_note}
{chr(10).join(sub_lines) if sub_lines else '- none beyond the apex'}

## Positive — what is NOT exposed

{pos_md}
- Mail routing: MX {mx_line}
- Exposed-file probes: {probes_line}

## What was checked

DNS TXT (SPF + DMARC), MX and CAA lookups · certificate-transparency subdomain enumeration with live probes of each · TLS handshake and certificate (issuer, protocol, verification) · HTTP security headers on the site origin and the www host · exposed-file probes ({len(PROBES)} classic paths). **Not run:** port scanning, credentialed checks, and breach-database lookups.
"""
    md += PAID_AUDIT_CTA.format(url=PAID_AUDIT_URL, domain=domain)
    return {
        "domain": domain,
        "findings": [{"severity": s, "title": t, "detail": d} for s, t, d in findings],
        "positives": positives,
        "unverified": [{"check": c, "reason": r} for c, r in unverified],
        "subdomains": subs,
        "mx": mx,
        "markdown": md,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="External Exposure Audit (Savage AI Studios)")
    ap.add_argument("domain", help="Domain to audit, e.g. example.com")
    ap.add_argument("--json", action="store_true", help="Print JSON instead of Markdown")
    args = ap.parse_args()
    result = audit_domain(args.domain)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(result["markdown"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
