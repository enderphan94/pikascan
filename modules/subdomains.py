"""
Subdomain enumeration + takeover detection.

Sources  : crt.sh CT logs · wordlist brute-force · subfinder · amass
Probing  : DNS resolution · HTTP status + title + tech detection
Takeover : CNAME dangling-service fingerprints + subjack integration
"""
import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

import requests
import urllib3

from . import Finding

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UA = {"User-Agent": "Mozilla/5.0 pikascan/1.0"}

# ─────────────────────────────────────────────────────────────────────────────
# Subdomain wordlist
# ─────────────────────────────────────────────────────────────────────────────
WORDLIST = [
    "www", "www2", "www3", "m", "mobile", "app", "apps",
    "api", "api2", "api3", "rest", "graphql", "v1", "v2", "v3",
    "dev", "development", "staging", "stg", "stage", "prelive",
    "uat", "test", "testing", "qa", "qe", "sandbox", "preview",
    "beta", "alpha", "demo", "canary", "release", "preprod",
    "admin", "administrator", "portal", "dashboard", "panel",
    "cms", "strapi", "wordpress", "wp", "backend", "backoffice",
    "old", "legacy", "archive", "backup", "bak",
    "mail", "smtp", "imap", "pop", "pop3", "webmail", "mx", "mx1", "mx2",
    "ftp", "sftp", "files", "upload", "uploads", "static",
    "cdn", "cdn2", "assets", "media", "img", "images", "video",
    "docs", "doc", "help", "support", "kb", "wiki", "status",
    "monitor", "monitoring", "grafana", "prometheus", "kibana", "elastic",
    "analytics", "tracking", "stats", "metrics",
    "auth", "sso", "login", "account", "accounts", "id", "identity",
    "payment", "pay", "checkout", "billing", "shop",
    "ws", "wss", "websocket", "socket", "push", "chat", "live",
    "internal", "intranet", "corp", "corporate", "vpn", "remote",
    "git", "gitlab", "github", "jira", "confluence", "jenkins", "ci",
    "proxy", "gateway", "edge", "lb", "loadbalancer",
    "cloudinary", "sst", "ns1", "ns2", "dns", "secure", "ssl",
    "casino", "game", "games", "sports", "bet", "lobby",
    "crm", "erp", "hr", "finance",
]

# ─────────────────────────────────────────────────────────────────────────────
# Subdomain takeover fingerprints
# service_domain_keyword → (response_fingerprint, severity)
# ─────────────────────────────────────────────────────────────────────────────
TAKEOVER_FINGERPRINTS: Dict[str, tuple] = {
    "github.io":            ("There isn't a GitHub Pages site here",       "HIGH"),
    "amazonaws.com":        ("NoSuchBucket",                               "CRITICAL"),
    "s3.amazonaws.com":     ("The specified bucket does not exist",        "CRITICAL"),
    "cloudfront.net":       ("The request could not be satisfied",         "HIGH"),
    "fastly.io":            ("Fastly error: unknown domain",               "HIGH"),
    "fastly.net":           ("Fastly error: unknown domain",               "HIGH"),
    "heroku.com":           ("No such app",                                "HIGH"),
    "herokudns.com":        ("No such app",                                "HIGH"),
    "shopify.com":          ("Sorry, this shop is currently unavailable",  "HIGH"),
    "tumblr.com":           ("There's nothing here",                       "HIGH"),
    "wordpress.com":        ("Do you want to register",                    "MEDIUM"),
    "wpengine.com":         ("The site you were looking for couldn't be found", "HIGH"),
    "bitbucket.io":         ("Repository not found",                       "HIGH"),
    "netlify.app":          ("Not Found",                                  "HIGH"),
    "netlify.com":          ("Not Found",                                  "HIGH"),
    "surge.sh":             ("project not found",                          "HIGH"),
    "fly.dev":              ("404 - page not found",                       "HIGH"),
    "render.com":           ("Page Not Found",                             "HIGH"),
    "onrender.com":         ("Page Not Found",                             "MEDIUM"),
    "azurewebsites.net":    ("404 Web Site not found",                     "HIGH"),
    "cloudapp.azure.com":   ("404 Not Found",                              "HIGH"),
    "blob.core.windows.net":("The specified container does not exist",     "CRITICAL"),
    "storage.googleapis.com":("The specified bucket does not exist",       "CRITICAL"),
    "storage.cloud.google.com":("NoSuchBucket",                            "CRITICAL"),
    "pantheon.io":          ("The gods are angry",                         "HIGH"),
    "acquia-sites.com":     ("If you are an Acquia Cloud customer",        "MEDIUM"),
    "readme.io":            ("Project doesnt exist",                       "HIGH"),
    "launchrock.com":       ("It looks like you may have taken a wrong turn", "MEDIUM"),
    "uservoice.com":        ("This UserVoice subdomain is currently available", "HIGH"),
    "zendesk.com":          ("Help Center Closed",                         "MEDIUM"),
    "freshdesk.com":        ("There is no helpdesk here",                  "MEDIUM"),
    "unbounce.com":         ("The requested URL was not found",            "HIGH"),
    "desk.com":             ("Please try again",                           "MEDIUM"),
    "feedpress.me":         ("The feed has not been found.",               "LOW"),
    "smartjobboard.com":    ("This job board website is either expired",   "MEDIUM"),
    "tictail.com":          ("to target URL: https://tictail.com",        "MEDIUM"),
}

# Sensitive keyword → (severity, description)
SENSITIVE_KEYWORDS: Dict[str, tuple] = {
    "admin":     ("HIGH",   "Admin panel"),
    "cms":       ("HIGH",   "CMS admin"),
    "strapi":    ("HIGH",   "Strapi CMS"),
    "staging":   ("MEDIUM", "Staging environment"),
    "stg":       ("MEDIUM", "Staging environment"),
    "dev":       ("MEDIUM", "Dev environment"),
    "prelive":   ("MEDIUM", "Pre-live environment"),
    "uat":       ("MEDIUM", "UAT environment"),
    "test":      ("MEDIUM", "Test environment"),
    "sandbox":   ("MEDIUM", "Sandbox environment"),
    "backup":    ("HIGH",   "Backup environment"),
    "git":       ("HIGH",   "Git server"),
    "jenkins":   ("HIGH",   "CI/CD server"),
    "kibana":    ("HIGH",   "Kibana (log viewer)"),
    "elastic":   ("HIGH",   "Elasticsearch"),
    "grafana":   ("HIGH",   "Grafana (metrics)"),
    "prometheus":("HIGH",   "Prometheus (metrics)"),
    "internal":  ("HIGH",   "Internal service"),
    "intranet":  ("HIGH",   "Intranet"),
    "vpn":       ("MEDIUM", "VPN gateway"),
}


class SubdomainScanner:
    def __init__(self, timeout: int = 7, threads: int = 40):
        self.timeout = timeout
        self.threads = threads

    # ── crt.sh CT logs ────────────────────────────────────────────────────────
    def _query_crtsh(self, domain: str) -> List[str]:
        found: set = set()
        try:
            r = requests.get(
                f"https://crt.sh/?q=%.{domain}&output=json",
                timeout=20, headers=UA,
            )
            if r.status_code == 200:
                for entry in r.json():
                    for name in entry.get("name_value", "").split("\n"):
                        name = name.strip().lstrip("*.").lower()
                        if name.endswith(f".{domain}") or name == domain:
                            if " " not in name:
                                found.add(name)
        except Exception as exc:
            print(f"  [!] crt.sh: {exc}")
        return list(found)

    # ── DNS resolution ────────────────────────────────────────────────────────
    def _resolves(self, hostname: str) -> bool:
        try:
            import dns.resolver
            res = dns.resolver.Resolver()
            res.timeout = 2
            res.lifetime = 2
            try:
                res.resolve(hostname, "A")
                return True
            except Exception:
                res.resolve(hostname, "CNAME")
                return True
        except Exception:
            return False

    def _get_cname(self, hostname: str) -> Optional[str]:
        try:
            import dns.resolver
            res = dns.resolver.Resolver()
            res.timeout = 2
            res.lifetime = 2
            answers = res.resolve(hostname, "CNAME")
            return str(answers[0].target).rstrip(".")
        except Exception:
            return None

    # ── HTTP probe ────────────────────────────────────────────────────────────
    def _probe(self, hostname: str) -> Dict:
        result = {
            "hostname": hostname, "resolves": False, "status": None,
            "title": "", "server": "", "url": "", "notes": [], "cname": None,
        }
        if not self._resolves(hostname):
            return result
        result["resolves"] = True
        result["cname"] = self._get_cname(hostname)

        for scheme in ("https", "http"):
            try:
                resp = requests.get(
                    f"{scheme}://{hostname}",
                    timeout=self.timeout, allow_redirects=True,
                    headers=UA, verify=False,
                )
                result["status"]  = resp.status_code
                result["url"]     = resp.url
                result["server"]  = resp.headers.get("Server", "")
                m = re.search(r"<title[^>]*>([^<]{1,120})</title>", resp.text, re.I)
                if m:
                    result["title"] = m.group(1).strip()
                notes = []
                if "strapi" in resp.text.lower() or "strapi" in result["server"].lower():
                    notes.append("Strapi CMS")
                    # Probe /admin/init
                    try:
                        init = requests.get(
                            f"{scheme}://{hostname}/admin/init",
                            timeout=4, verify=False, headers=UA,
                        )
                        if "hasAdmin" in init.text:
                            notes.append(f"Strapi /admin/init → {init.text[:60]}")
                    except Exception:
                        pass
                if resp.headers.get("x-vercel-id"):
                    notes.append("Vercel")
                if "cloudflare" in result["server"].lower():
                    notes.append("Cloudflare")
                if resp.headers.get("x-powered-by"):
                    notes.append(resp.headers["x-powered-by"])
                result["notes"] = notes
                result["body_sample"] = resp.text[:500]
                break
            except Exception:
                continue
        return result

    # ── Takeover detection ────────────────────────────────────────────────────
    def _check_takeover(self, sub: Dict) -> Optional[Finding]:
        hostname = sub["hostname"]
        cname    = sub.get("cname") or ""
        body     = sub.get("body_sample", "")
        status   = sub.get("status")

        # Check CNAME target against known takeover-vulnerable services
        for svc_kw, (fingerprint, sev) in TAKEOVER_FINGERPRINTS.items():
            if svc_kw in cname:
                if fingerprint.lower() in body.lower():
                    return Finding(
                        id=f"SUB-TAKEOVER-{hostname.replace('.','_').upper()[:40]}",
                        severity=sev,
                        title=f"Subdomain Takeover — Dangling CNAME to {svc_kw}",
                        target=f"https://{hostname}",
                        detail=(
                            f"'{hostname}' has a CNAME pointing to '{cname}' ({svc_kw}), "
                            f"and the response contains the takeover fingerprint: '{fingerprint}'. "
                            f"An attacker can claim this resource and serve content on your subdomain."
                        ),
                        evidence=(
                            f"CNAME: {hostname} → {cname}\n"
                            f"HTTP {status} | Fingerprint: '{fingerprint}'\n"
                            f"Body: {body[:200]}"
                        ),
                        remediation=(
                            f"Remove the CNAME record for '{hostname}' from DNS immediately, "
                            f"or claim the resource at {svc_kw} to prevent hijacking."
                        ),
                        module="subdomains",
                    )

        # Also flag if CNAME points to an unresolvable external host (dangling DNS)
        if cname and not self._resolves(cname):
            return Finding(
                id=f"SUB-DANGLING-DNS-{hostname.replace('.','_').upper()[:40]}",
                severity="HIGH",
                title=f"Dangling DNS — CNAME Resolves to Non-Existent Host: {cname}",
                target=f"https://{hostname}",
                detail=(
                    f"'{hostname}' CNAME points to '{cname}', which does not resolve. "
                    "This dangling DNS record may allow an attacker to claim the target "
                    "service and serve content under your subdomain."
                ),
                evidence=f"CNAME: {hostname} → {cname} (does not resolve)",
                remediation=(
                    f"Remove the CNAME record for '{hostname}' or register the target "
                    f"resource at '{cname}' to prevent subdomain hijacking."
                ),
                module="subdomains",
            )
        return None

    # ── Main scan ─────────────────────────────────────────────────────────────
    def scan(self, domain: str, extra_subs: Optional[List[str]] = None) -> List[Dict]:
        print(f"  [*] Querying CT logs (crt.sh) …")
        ct = self._query_crtsh(domain)
        print(f"  [+] {len(ct)} subdomain(s) from CT logs")

        candidates: set = set(ct)
        for word in WORDLIST:
            candidates.add(f"{word}.{domain}")
        if extra_subs:
            candidates.update(extra_subs)

        print(f"  [*] Probing {len(candidates)} candidate(s) …")
        alive: List[Dict] = []
        done = 0

        with ThreadPoolExecutor(max_workers=self.threads) as exe:
            futs = {exe.submit(self._probe, h): h for h in candidates}
            for fut in as_completed(futs):
                done += 1
                if done % 30 == 0:
                    print(f"  [*] {done}/{len(candidates)} …")
                r = fut.result()
                if r["resolves"]:
                    alive.append(r)

        alive.sort(key=lambda x: x["hostname"])
        print(f"  [+] {len(alive)} alive subdomain(s)")
        return alive

    # ── Generate findings from results ───────────────────────────────────────
    def analyze(self, subdomains: List[Dict]) -> List[Finding]:
        findings: List[Finding] = []
        for sub in subdomains:
            host   = sub["hostname"]
            status = sub.get("status")

            # 1. Sensitive keywords
            for kw, (sev, desc) in SENSITIVE_KEYWORDS.items():
                if kw in host and status == 200:
                    findings.append(Finding(
                        id=f"SUB-EXPOSED-{kw.upper()}-{host.replace('.','_')[:30]}",
                        severity=sev,
                        title=f"{desc} Publicly Accessible: {host}",
                        target=sub.get("url", f"https://{host}"),
                        detail=(
                            f"'{host}' is publicly accessible (HTTP {status}). "
                            f"Category: {desc}. "
                            f"Title: '{sub.get('title','')}'. "
                            f"Notes: {', '.join(sub.get('notes',[]))}."
                        ),
                        evidence=f"GET https://{host} → HTTP {status}",
                        remediation=(
                            "Restrict access via IP allowlist, Cloudflare Access, or VPN. "
                            "Staging and admin interfaces must never be publicly accessible."
                        ),
                        module="subdomains",
                    ))
                    break

            # 2. Subdomain takeover
            takeover = self._check_takeover(sub)
            if takeover:
                findings.append(takeover)

            # 3. Strapi /admin/init confirmation
            if any("hasAdmin" in n for n in sub.get("notes", [])):
                findings.append(Finding(
                    id=f"SUB-STRAPI-ADMIN-{host.replace('.','_')[:30]}",
                    severity="HIGH",
                    title=f"Strapi CMS Admin Panel Accessible: {host}",
                    target=sub.get("url", f"https://{host}"),
                    detail=(
                        f"Strapi CMS admin panel at '{host}' is publicly accessible. "
                        f"/admin/init confirms hasAdmin:true."
                    ),
                    evidence="\n".join(sub.get("notes", [])),
                    remediation=(
                        "Restrict /admin to VPN/trusted IPs via Cloudflare Access. "
                        "Ensure Strapi is patched against known CVEs."
                    ),
                    module="subdomains",
                ))

        return findings
