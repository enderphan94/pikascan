"""
JavaScript file analyzer — secret detection + DOM vulnerability patterns.

Secret patterns (40+):
  AWS, GCP, Azure, GitHub, Stripe, Twilio, SendGrid, Slack, Firebase,
  Sentry, Mapbox, Algolia, BetterStack, Braintree, Cloudinary, MongoDB,
  JWT, private keys, OAuth tokens, connection strings …

DOM/JS vulnerability patterns:
  innerHTML sinks, document.write, eval, setTimeout(string),
  location.href with user input, postMessage without origin check,
  prototype pollution, open redirect, localStorage sensitive keys,
  JSONP callbacks, jQuery DOM sinks, hash-based XSS vectors …
"""
import re
from typing import Dict, List, Tuple
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup

from . import Finding

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HEADERS = {"User-Agent": "Mozilla/5.0 pikascan/1.0"}
MAX_EVIDENCE_LINES = 4
CONTEXT_CHARS = 60     # chars around a match for evidence snippet


# ─────────────────────────────────────────────────────────────────────────────
# Pattern table  →  (regex, severity, title, remediation_key)
# ─────────────────────────────────────────────────────────────────────────────

# ── 1. Secrets & API keys ─────────────────────────────────────────────────────
SECRET_PATTERNS: List[Tuple[str, str, str, str]] = [
    # AWS
    (r'AKIA[0-9A-Z]{16}',
     "CRITICAL", "AWS Access Key ID Hardcoded", "aws"),
    (r'(?i)aws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key[\s:="\']+([A-Za-z0-9/+=]{40})',
     "CRITICAL", "AWS Secret Access Key Hardcoded", "aws"),

    # GCP / Google
    (r'AIza[0-9A-Za-z\-_]{35}',
     "HIGH", "Google API Key Hardcoded", "api_key"),
    (r'(?i)"type"\s*:\s*"service_account"',
     "CRITICAL", "GCP Service Account JSON Hardcoded", "aws"),

    # GitHub
    (r'(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36}',
     "HIGH", "GitHub Personal Access Token Hardcoded", "api_key"),
    (r'github[_\-\s]?(?:token|api[_\-\s]?key)[\s:="\']+([A-Za-z0-9_]{40})',
     "HIGH", "GitHub API Token Hardcoded", "api_key"),

    # Stripe
    (r'sk_live_[0-9A-Za-z]{24}',
     "CRITICAL", "Stripe Live Secret Key Hardcoded", "api_key"),
    (r'pk_live_[0-9A-Za-z]{24}',
     "HIGH", "Stripe Live Publishable Key Hardcoded", "api_key"),
    (r'sk_test_[0-9A-Za-z]{24}',
     "MEDIUM", "Stripe Test Secret Key Hardcoded", "api_key"),
    (r'rk_live_[0-9A-Za-z]{24}',
     "CRITICAL", "Stripe Restricted Key Hardcoded", "api_key"),

    # Twilio
    (r'AC[a-zA-Z0-9]{32}',
     "HIGH", "Twilio Account SID Hardcoded", "api_key"),
    (r'(?i)twilio[^\n]{0,40}auth[^\n]{0,10}["\']([a-zA-Z0-9]{32})["\']',
     "HIGH", "Twilio Auth Token Hardcoded", "api_key"),

    # SendGrid
    (r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}',
     "HIGH", "SendGrid API Key Hardcoded", "api_key"),

    # Slack
    (r'xox[baprs]-[0-9A-Za-z\-]{10,}',
     "HIGH", "Slack Token Hardcoded", "api_key"),
    (r'hooks\.slack\.com/services/[A-Za-z0-9/]{40,}',
     "HIGH", "Slack Webhook URL Hardcoded", "api_key"),

    # Firebase
    (r'(?i)firebase[^\n]{0,40}api[_\-]?key["\s:=]+["\']([A-Za-z0-9\-_]{30,})["\']',
     "HIGH", "Firebase API Key Hardcoded", "api_key"),
    (r'firebaseConfig\s*=\s*\{',
     "MEDIUM", "Firebase Configuration Block Found in JS", "api_key"),

    # BetterStack / Logtail
    (r'(?i)(?:logtailSourceToken|betterstack[_\-]?token|logtail[_\-]?token)'
     r'[\s:="\']+([A-Za-z0-9_\-]{20,})',
     "MEDIUM", "BetterStack/Logtail Write Token Hardcoded", "betterstack"),

    # Sentry
    (r'https://[a-f0-9]{32}@(?:o\d+\.)?ingest\.sentry\.io/\d+',
     "MEDIUM", "Sentry DSN with Auth Token Hardcoded", "api_key"),

    # Mapbox
    (r'pk\.eyJ1[A-Za-z0-9\-_\.]{40,}',
     "HIGH", "Mapbox Public Token Hardcoded", "api_key"),

    # Algolia
    (r'(?i)algolia[^\n]{0,30}(?:api[_\-]?key|app[_\-]?id)[\s:="\']+([A-Za-z0-9]{20,})',
     "MEDIUM", "Algolia API Key/App ID Hardcoded", "api_key"),

    # Braintree / PayPal
    (r'(?i)braintree[^\n]{0,30}(?:token|key)[\s:="\']+([A-Za-z0-9_\-]{20,})',
     "HIGH", "Braintree/PayPal Token Hardcoded", "api_key"),

    # Cloudinary
    (r'cloudinary://[a-zA-Z0-9]+:[a-zA-Z0-9_\-]+@[a-zA-Z0-9]+',
     "HIGH", "Cloudinary Credentials URL Hardcoded", "api_key"),

    # MongoDB
    (r'mongodb(?:\+srv)?://[^:]+:[^@]+@[^\s"\'<>]+',
     "CRITICAL", "MongoDB Connection String with Credentials Hardcoded", "db_creds"),

    # SQL databases
    (r'(?:postgresql|mysql|mssql|jdbc)://[^:]+:[^@]+@[^\s"\'<>]+',
     "CRITICAL", "Database Connection String with Credentials Hardcoded", "db_creds"),

    # Redis
    (r'redis://:[^@]+@[^\s"\'<>]+',
     "HIGH", "Redis Connection String with Password Hardcoded", "db_creds"),

    # Generic credentials
    (r'(?i)(?:password|passwd|pwd|secret)\s*[:=]\s*["\']([^"\']{8,})["\']',
     "HIGH", "Hardcoded Password / Secret Found", "hardcoded_creds"),

    # Generic API key
    (r'(?i)(?:api[_\-]?key|apikey|access[_\-]?token|auth[_\-]?token|secret[_\-]?key)'
     r'[\s:="\']+([A-Za-z0-9_\-\/+=]{32,})',
     "HIGH", "Hardcoded API Key / Token Found", "api_key"),

    # JWT
    (r'eyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]+',
     "HIGH", "Hardcoded JWT Token Found", "jwt"),

    # Private keys
    (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
     "CRITICAL", "Private Key Material Hardcoded in JS Bundle", "private_key"),

    # Azure
    (r'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{80,}',
     "CRITICAL", "Azure Storage Account Key Hardcoded", "aws"),

    # npm token
    (r'npm_[A-Za-z0-9]{36}',
     "HIGH", "npm Access Token Hardcoded", "api_key"),
]


# ── 2. DOM / JS vulnerability sinks ──────────────────────────────────────────
DOM_PATTERNS: List[Tuple[str, str, str, str]] = [
    # innerHTML / outerHTML assignments
    (r'\.innerHTML\s*[+]?=\s*(?!DOMPurify|sanitize)',
     "MEDIUM", "Unsanitized innerHTML Assignment — Potential XSS Sink", "dom_xss"),
    (r'\.outerHTML\s*=\s*',
     "MEDIUM", "outerHTML Assignment — Potential XSS Sink", "dom_xss"),

    # document.write / writeln
    (r'document\.write(?:ln)?\s*\(',
     "MEDIUM", "document.write() Used — DOM XSS Sink", "dom_xss"),

    # eval()-like sinks
    (r'\beval\s*\(',
     "HIGH", "eval() Call Found — Arbitrary Code Execution Risk", "eval"),
    (r'\bnew\s+Function\s*\(',
     "HIGH", "new Function() Call Found — Arbitrary Code Execution Risk", "eval"),
    (r'setTimeout\s*\(\s*["\`]',
     "MEDIUM", "setTimeout() with String Argument — eval-equivalent XSS Risk", "eval"),
    (r'setInterval\s*\(\s*["\`]',
     "MEDIUM", "setInterval() with String Argument — eval-equivalent XSS Risk", "eval"),

    # Open redirect sinks (location manipulation with input)
    (r'(?:window\.)?location(?:\.href|\.replace|\.assign)?\s*=\s*'
     r'(?:.*?(?:param|query|search|hash|url|redirect|return|next)[^\n]{0,60})',
     "HIGH", "Potential Open Redirect — location Manipulation with User Input", "open_redirect"),
    (r'window\.open\s*\(\s*(?:.*?(?:param|query|url|href|link))',
     "MEDIUM", "window.open() with Potentially User-Controlled URL", "open_redirect"),

    # Hash-based XSS vectors
    (r'document\.location\.hash|location\.hash',
     "MEDIUM", "location.hash Used — Potential DOM XSS via URL Fragment", "dom_xss"),
    (r'decodeURIComponent\s*\(\s*(?:window\.)?location',
     "HIGH", "decodeURIComponent(location.*) — Classic Hash-Based XSS Sink", "dom_xss"),

    # postMessage without origin validation
    (r'addEventListener\s*\(\s*["\']message["\']',
     "MEDIUM", "postMessage Listener Found — Verify Origin Validation Is Present", "postmessage"),
    (r'(?:e|event|msg)\.data\b',
     "LOW", "postMessage .data Used — Ensure Sender Origin Is Validated", "postmessage"),

    # Prototype pollution
    (r'__proto__\s*[\[=]|prototype\[.{0,20}constructor',
     "HIGH", "Prototype Pollution Sink Found (__proto__ / prototype.constructor)", "prototype_pollution"),
    (r'Object\.assign\s*\([^,]+,\s*(?:req|params|body|query|input)',
     "HIGH", "Object.assign with User-Controlled Source — Prototype Pollution Risk", "prototype_pollution"),

    # jQuery sinks
    (r'\$\s*\([^)]+\)\s*\.html\s*\(',
     "MEDIUM", "jQuery .html() Sink — Unsanitized Content May Cause XSS", "dom_xss"),
    (r'\$\s*\([^)]+\)\s*\.append\s*\(',
     "LOW", "jQuery .append() Sink — Audit for Unsanitized HTML Input", "dom_xss"),

    # JSONP (cross-site data theft)
    (r'callback\s*=\s*(?:\?|&|=)\s*|[?&]callback=|[?&]jsonp=|[?&]cb=',
     "MEDIUM", "JSONP Callback Parameter Found — Potential Cross-Site Data Theft", "jsonp"),
    (r'(?i)(?:function|var|const|let)\s+\w*callback\w*\s*=',
     "LOW", "JSONP-style Callback Function Defined", "jsonp"),

    # localStorage / sessionStorage with sensitive keys
    (r'(?:localStorage|sessionStorage)\.setItem\s*\(\s*["\']'
     r'(?:password|token|secret|key|auth|session|jwt|credential)',
     "HIGH", "Sensitive Data Written to localStorage/sessionStorage", "storage"),
    (r'(?:localStorage|sessionStorage)\.getItem\s*\(\s*["\']'
     r'(?:password|token|secret|key|auth|session|jwt|credential)',
     "MEDIUM", "Sensitive Data Read from localStorage/sessionStorage", "storage"),

    # document.URL / location.search in string context
    (r'document\.URL\b|location\.search\b|location\.href\b',
     "LOW", "DOM Property Used as Data Source — Audit for Injection into DOM Sinks", "dom_xss"),

    # dangerouslySetInnerHTML (React-specific)
    (r'dangerouslySetInnerHTML\s*=\s*\{\s*\{',
     "MEDIUM", "React dangerouslySetInnerHTML Without DOMPurify — Potential XSS", "dom_xss"),
]


# ── 3. Config / staging / third-party leaks ───────────────────────────────────
CONFIG_PATTERNS: List[Tuple[str, str, str, str]] = [
    (r'https?://[a-z0-9\-]+\.onrender\.com[^\s"\'<>]{0,100}',
     "HIGH", "External Relay / Proxy Service URL (possible open unauthenticated relay)", "proxy"),
    (r'(?i)sumsub[^\s"\'<>]{0,120}',
     "HIGH", "SumSub KYC Configuration Found — Check for Open Proxy Relay", "sumsub"),
    (r'(?i)(?:gib|group.?ib)[^\s"\'<>]{0,60}(?:uat|staging|stg)',
     "MEDIUM", "Group-IB Staging/UAT Config in Production JS Bundle", "staging_config"),
    (r'(?i)kreditz[^\s"\'<>]{0,120}',
     "MEDIUM", "Kreditz (Open Banking) Configuration Found in JS", "third_party"),
    (r'(?i)showDevToolbar\s*[:=]\s*(?:true|!0)',
     "MEDIUM", "Development Toolbar Enabled in JS Bundle", "dev_config"),
    (r'https?://(?:staging|stg|dev|prelive|uat|test|sandbox)[.\-][^\s"\'<>]{5,100}',
     "MEDIUM", "Staging/Dev URL Hardcoded in Production Bundle", "staging_url"),
    (r'\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b',
     "MEDIUM", "Internal RFC-1918 IP Address Found in JS Bundle", "internal_ip"),
    (r'(?i)(?:intercom|crisp|drift|zendesk)[^\n]{0,60}(?:app[_\-]?id|token|key)'
     r'[\s:="\']+([A-Za-z0-9_\-]{10,})',
     "MEDIUM", "Live-Chat Service Token Hardcoded (Intercom/Crisp/Drift/Zendesk)", "api_key"),
    (r'(?i)segment[^\n]{0,30}write[_\-]?key[\s:="\']+([A-Za-z0-9]{20,})',
     "MEDIUM", "Segment Analytics Write Key Hardcoded", "api_key"),
    (r'(?i)mixpanel[^\n]{0,30}token[\s:="\']+([A-Za-z0-9]{20,})',
     "LOW", "Mixpanel Token Hardcoded (write-only, but exposes analytics)", "api_key"),
]


# ── 4. Info disclosure ────────────────────────────────────────────────────────
DISCLOSURE_PATTERNS: List[Tuple[str, str, str, str]] = [
    (r'//# sourceMappingURL=(.+\.map)',
     "LOW", "Source Map Reference Found — Source Code May Be Recoverable", "source_map"),
    (r'[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}',
     "INFO", "Email Address Exposed in JS Bundle", "email_exposure"),
    (r'(?i)(?:todo|fixme|hack|xxx|bug|workaround|temp|hardcoded)\s*[:!]',
     "INFO", "Developer Comment (TODO/FIXME/HACK) Found in Production JS", "dev_comment"),
    (r'(?i)console\.(?:log|error|warn|debug)\(',
     "INFO", "console.log() Left in Production JS — May Leak Internal Info", "console_leak"),
    (r'(?i)debugger\s*;',
     "LOW", "debugger Statement Left in Production JS", "dev_comment"),
]


# ── All patterns combined ─────────────────────────────────────────────────────
ALL_PATTERNS = SECRET_PATTERNS + DOM_PATTERNS + CONFIG_PATTERNS + DISCLOSURE_PATTERNS

REMEDIATION_MAP: Dict[str, str] = {
    "aws":            "Rotate credentials immediately. Use IAM roles instead of static keys. Store secrets in AWS Secrets Manager / SSM Parameter Store.",
    "api_key":        "Remove the key from client-side code. Proxy sensitive API calls server-side and store keys in environment variables or a secrets manager.",
    "jwt":            "Revoke the token. JWTs must never be hardcoded — generate them server-side per request.",
    "private_key":    "Revoke the key immediately. Private keys must never appear in client-side bundles.",
    "db_creds":       "Rotate database credentials immediately. Database connections must only occur server-side behind an API layer.",
    "hardcoded_creds":"Remove all hardcoded credentials. Use environment-specific secret management.",
    "betterstack":    "Rotate the token. Move log ingestion to a server-side proxy — source tokens must never appear in client JS.",
    "proxy":          "Authenticate the relay endpoint. Restrict CORS to your domain only. Validate all forwarded requests server-side.",
    "sumsub":         "Ensure the SumSub proxy requires authentication and restricts CORS to your domain. Remove the proxy URL from client JS.",
    "staging_config": "Use build-time environment variables to exclude staging configs from production bundles.",
    "third_party":    "Review third-party SDK configs. Remove staging flags and debug credentials from production bundles.",
    "dev_config":     "Gate debug/dev toolbars behind build-time environment checks. They must not appear in production.",
    "staging_url":    "Use environment variables for all endpoint URLs. Never hardcode staging/dev endpoints in production bundles.",
    "internal_ip":    "Remove internal IP addresses from client-side code. Use resolvable public hostnames gated by authentication.",
    "source_map":     "Strip sourceMappingURL from production builds or serve source maps only to authenticated internal users.",
    "email_exposure": "Review whether admin/internal emails should be exposed. Obfuscate or remove where unnecessary.",
    "dom_xss":        "Wrap all dynamic HTML insertion with DOMPurify.sanitize(). Audit every innerHTML / document.write / dangerouslySetInnerHTML. Consider a strict CSP.",
    "eval":           "Replace eval() and new Function() with safe alternatives. If absolutely needed, allowlist input strictly. Add CSP 'unsafe-eval' removal.",
    "open_redirect":  "Validate and allowlist all redirect targets server-side. Never trust user-supplied URL parameters directly.",
    "postmessage":    "Always validate e.origin in postMessage handlers before processing e.data. Use a strict origin allowlist.",
    "prototype_pollution": "Use Object.create(null) for untrusted data accumulation. Validate JSON keys against a strict allowlist. Apply a prototype pollution sanitizer.",
    "jsonp":          "Replace JSONP with CORS-enabled JSON APIs. If JSONP is required, validate the callback name against a strict allowlist.",
    "storage":        "Do not store sensitive tokens in localStorage/sessionStorage (accessible by XSS). Use HttpOnly cookies for session tokens.",
    "dev_comment":    "Remove TODO/FIXME/console.log/debugger statements before production builds using a bundler lint step.",
    "console_leak":   "Remove all console.log statements from production builds. Use a build plugin (e.g., terser drop_console) to strip them automatically.",
}


class JSAnalyzer:
    def __init__(self, timeout: int = 12, max_js_size: int = 8 * 1024 * 1024):
        self.timeout = timeout
        self.max_js_size = max_js_size

    # ── Collect JS URLs from the main page ────────────────────────────────────
    def _collect_js_urls(self, base_url: str) -> List[str]:
        js_urls: List[str] = []
        try:
            resp = requests.get(base_url, timeout=self.timeout, headers=HEADERS, verify=False)
            soup = BeautifulSoup(resp.text, "html.parser")

            for tag in soup.find_all("script", src=True):
                js_urls.append(urljoin(base_url, tag["src"]))

            for tag in soup.find_all("link", rel=True):
                rels = tag.get("rel", [])
                if isinstance(rels, str):
                    rels = [rels]
                if any(r in ("preload", "modulepreload") for r in rels):
                    href = tag.get("href", "")
                    if href.endswith(".js"):
                        js_urls.append(urljoin(base_url, href))
        except Exception as exc:
            print(f"  [!] Could not fetch main page: {exc}")

        seen: set = set()
        return [u for u in js_urls if not (u in seen or seen.add(u))]

    # ── Download one JS file ──────────────────────────────────────────────────
    def _download(self, url: str) -> str:
        try:
            resp = requests.get(url, timeout=self.timeout, headers=HEADERS,
                                verify=False, stream=True)
            if resp.status_code != 200:
                return ""
            chunks: List[bytes] = []
            size = 0
            for chunk in resp.iter_content(65536):
                size += len(chunk)
                if size > self.max_js_size:
                    return ""
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
        except Exception:
            return ""

    # ── Extract evidence snippet with line number ─────────────────────────────
    def _evidence_snippet(self, content: str, pattern: str) -> List[str]:
        lines = content.split("\n")
        snippets: List[str] = []
        compiled = re.compile(pattern)
        for lineno, line in enumerate(lines, 1):
            if compiled.search(line):
                snippet = line.strip()[:120]
                snippets.append(f"  Line {lineno:5d}: {snippet}")
                if len(snippets) >= MAX_EVIDENCE_LINES:
                    break
        return snippets

    # ── Analyze one JS file against all patterns ──────────────────────────────
    def _analyze(self, url: str, content: str) -> List[Finding]:
        findings: List[Finding] = []
        seen: set = set()
        filename = urlparse(url).path.split("/")[-1] or url[-40:]

        for pattern, severity, title, rkey in ALL_PATTERNS:
            if not re.search(pattern, content):
                continue

            dedup = (filename, title)
            if dedup in seen:
                continue
            seen.add(dedup)

            match_count = len(re.findall(pattern, content))
            snippets = self._evidence_snippet(content, pattern)
            evidence = f"{match_count} match(es) in '{filename}':\n" + "\n".join(snippets)

            findings.append(Finding(
                id=f"JS-{rkey.upper()}-{re.sub(r'[^A-Z0-9]', '_', filename.upper())[:25]}",
                severity=severity,
                title=title,
                target=url,
                detail=(
                    f"Pattern matched {match_count} time(s) in '{filename}'. "
                    f"File size: {len(content):,} chars."
                ),
                evidence=evidence,
                remediation=REMEDIATION_MAP.get(rkey, "Review and remove sensitive data from client-side bundles."),
                module="js_analyzer",
            ))

        return findings

    # ── Main scan ─────────────────────────────────────────────────────────────
    def scan(self, base_url: str) -> Tuple[List[Finding], List[Dict]]:
        print(f"  [*] Collecting JS files from {base_url} …")
        js_urls = self._collect_js_urls(base_url)
        print(f"  [+] {len(js_urls)} JS file(s) found")

        all_findings: List[Finding] = []
        js_meta: List[Dict] = []
        summary: Dict[str, int] = {}

        for i, url in enumerate(js_urls, 1):
            filename = urlparse(url).path.split("/")[-1] or "unknown"
            print(f"  [*] [{i}/{len(js_urls)}] {filename}")
            content = self._download(url)
            if not content:
                continue

            file_findings = self._analyze(url, content)
            all_findings.extend(file_findings)
            js_meta.append({
                "url": url,
                "filename": filename,
                "size_bytes": len(content.encode()),
                "findings": len(file_findings),
            })

            for f in file_findings:
                summary[f.severity] = summary.get(f.severity, 0) + 1
                print(f"    [{f.severity}] {f.title}")

        print(f"  [+] JS analysis done — {len(all_findings)} finding(s) "
              f"({', '.join(f'{v} {k}' for k, v in summary.items())})")
        return all_findings, js_meta
