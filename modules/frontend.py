"""
Frontend / HTML security scanner.

Analyzes page HTML for client-side security issues that static JS analysis
and header checks miss — things that only make sense in the rendered DOM context.

Checks:
  1.  Subresource Integrity (SRI) — external scripts/styles loaded without integrity=
  2.  Form security — HTTP action, missing autocomplete, no CSRF indicator
  3.  Sensitive hidden form fields
  4.  Reverse tabnapping — target=_blank without rel=noopener noreferrer
  5.  Iframe sandbox missing
  6.  Meta-refresh open redirect
  7.  Mixed content — HTTP resources embedded on HTTPS pages
  8.  Inline event handlers — onclick/onerror/onload with user-data patterns
  9.  Verbose HTML comments — credentials, TODOs, API paths, version info
  10. Base tag injection opportunity
  11. Autocomplete on sensitive input fields
  12. Client-side template injection indicators (Angular, Vue, Handlebars, Jinja)
  13. Clickjacking — confirm no embedding protection (complements headers module)
  14. Password fields transmitted over HTTP
  15. Open-redirect meta tags / canonical links
"""
import re
from typing import List, Optional
from urllib.parse import urljoin, urlparse

import requests
import urllib3
from bs4 import BeautifulSoup, Comment, Tag

from . import Finding

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

UA = {"User-Agent": "Mozilla/5.0 pikascan/1.0"}

# ── Patterns for inline-handler content analysis ──────────────────────────────
SUSPICIOUS_HANDLER_PATTERNS = [
    re.compile(r"(?:document\.|window\.|location\.)", re.I),
    re.compile(r"(?:eval|fetch|XMLHttpRequest|innerHTML)", re.I),
    re.compile(r"(?:cookie|localStorage|sessionStorage)", re.I),
]

# ── Sensitive input field names (for autocomplete check) ─────────────────────
SENSITIVE_INPUT_NAMES = re.compile(
    r"(?:password|passwd|pwd|secret|pin|cvv|cvc|card[-_]?number"
    r"|credit[-_]?card|account[-_]?num|ssn|social[-_]?security"
    r"|iban|routing|bank[-_]?account|api[-_]?key|token|auth)",
    re.I,
)

# ── Verbose comment patterns ──────────────────────────────────────────────────
COMMENT_SECRETS = re.compile(
    r"(?:password|passwd|api[-_]?key|secret|token|auth|credential"
    r"|todo|fixme|hack|xxx|internal|debug|admin|staging|prod|config"
    r"|localhost|192\.168|10\.\d|172\.(1[6-9]|2\d|3[01])\.\d)",
    re.I,
)

# ── Client-side template injection patterns ───────────────────────────────────
TEMPLATE_PATTERNS = [
    (re.compile(r"\{\{[^}]{1,80}\}\}"),           "Angular/Vue/Handlebars template syntax"),
    (re.compile(r"\{%[^%]{1,80}%\}"),             "Jinja/Django/Twig template syntax"),
    (re.compile(r"ng-(?:model|bind|if|repeat)\s*="), "Angular directive — check for template injection"),
    (re.compile(r"v-(?:model|if|for|html)\s*="),  "Vue.js directive — check v-html for XSS"),
    (re.compile(r'\[innerHTML\]\s*='),             "Angular [innerHTML] binding — ensure sanitization"),
]

# ── HTTPS enforcement checks ──────────────────────────────────────────────────
PAGES_TO_CRAWL = [
    "",             # homepage
    "/login",
    "/en/login",
    "/register",
    "/signup",
    "/account",
    "/settings",
    "/checkout",
    "/payment",
    "/profile",
    "/contact",
    "/forgot-password",
    "/reset-password",
]


class FrontendScanner:
    def __init__(self, timeout: int = 12):
        self.timeout = timeout

    # ── Fetch a page ──────────────────────────────────────────────────────────
    def _fetch(self, url: str):
        try:
            r = requests.get(url, timeout=self.timeout, headers=UA,
                             verify=False, allow_redirects=True)
            return r
        except Exception:
            return None

    # ── 1. Subresource Integrity (SRI) ────────────────────────────────────────
    def _check_sri(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        parsed = urlparse(page_url)
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        no_sri: List[str] = []

        for tag in soup.find_all(["script", "link"]):
            src = tag.get("src") or tag.get("href", "")
            if not src:
                continue
            full = urljoin(page_url, src)
            tag_origin = f"{urlparse(full).scheme}://{urlparse(full).netloc}"
            # Only flag CROSS-ORIGIN resources
            if tag_origin == base_origin or not src.startswith("http"):
                continue
            if not tag.get("integrity"):
                no_sri.append(full)

        if no_sri:
            findings.append(Finding(
                id="FE-SRI-MISSING",
                severity="MEDIUM",
                title="Subresource Integrity (SRI) Missing on External Scripts/Styles",
                target=page_url,
                detail=(
                    f"{len(no_sri)} external resource(s) loaded without an 'integrity' attribute. "
                    "If the CDN or third-party host is compromised, malicious code runs in all visitors' browsers."
                ),
                evidence="\n".join(no_sri[:8]),
                remediation=(
                    "Add integrity= and crossorigin= attributes to every external <script> and <link>. "
                    "Generate hashes with: openssl dgst -sha384 -binary file.js | openssl base64 -A. "
                    "Use https://www.srihash.org for convenience."
                ),
                module="frontend",
            ))
        return findings

    # ── 2–4. Form security ─────────────────────────────────────────────────────
    def _check_forms(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        for form in soup.find_all("form"):
            action = form.get("action", page_url)
            full_action = urljoin(page_url, action)
            method = form.get("method", "GET").upper()

            # 2a. Form posts to HTTP
            if page_url.startswith("https://") and full_action.startswith("http://"):
                findings.append(Finding(
                    id=f"FE-FORM-HTTP-ACTION-{len(findings)}",
                    severity="HIGH",
                    title="Form Submits Credentials Over HTTP (Mixed Form Action)",
                    target=page_url,
                    detail=(
                        f"A form on the HTTPS page submits to: {full_action} (HTTP). "
                        "Submitted data (potentially passwords) is sent in cleartext."
                    ),
                    evidence=f"<form action='{full_action}' method='{method}'>",
                    remediation="Change the form action to use HTTPS. Enforce HTTPS sitewide via HSTS.",
                    module="frontend",
                ))

            # 2b. Password field without autocomplete=off / new-password
            for inp in form.find_all("input", {"type": re.compile("password", re.I)}):
                ac = (inp.get("autocomplete") or "").lower()
                if ac not in ("off", "new-password", "current-password"):
                    findings.append(Finding(
                        id=f"FE-FORM-AUTOCOMPLETE-{len(findings)}",
                        severity="LOW",
                        title="Password Field Missing autocomplete='new-password'",
                        target=page_url,
                        detail=(
                            "Password inputs without autocomplete='new-password' (for registration) "
                            "or 'current-password' (for login) may be auto-filled by password managers "
                            "incorrectly, or cached by browsers on shared devices."
                        ),
                        evidence=str(inp)[:200],
                        remediation=(
                            "Add autocomplete='current-password' on login forms. "
                            "Add autocomplete='new-password' on registration/change-password forms."
                        ),
                        module="frontend",
                    ))

            # 2c. No CSRF indicator in POST forms
            if method == "POST":
                inputs = form.find_all("input")
                has_csrf = any(
                    re.search(r"csrf|xsrf|_token|authenticity", inp.get("name", ""), re.I)
                    for inp in inputs
                )
                if not has_csrf:
                    findings.append(Finding(
                        id=f"FE-FORM-NO-CSRF-{len(findings)}",
                        severity="HIGH",
                        title="POST Form Has No Visible CSRF Token",
                        target=page_url,
                        detail=(
                            f"The POST form (action: {full_action}) contains no input field "
                            "matching common CSRF token names. This endpoint may be vulnerable "
                            "to Cross-Site Request Forgery if session cookies lack SameSite."
                        ),
                        evidence=f"<form action='{full_action}' method='POST'> — no csrf/xsrf hidden field",
                        remediation=(
                            "Add a synchronizer CSRF token to every POST form. "
                            "Validate server-side on submission."
                        ),
                        module="frontend",
                    ))

            # 3. Sensitive data in hidden fields
            for inp in form.find_all("input", {"type": "hidden"}):
                name = inp.get("name", "")
                val  = inp.get("value", "")
                if re.search(r"(?:token|key|secret|password|auth|internal|debug|admin)", name, re.I):
                    findings.append(Finding(
                        id=f"FE-HIDDEN-FIELD-{len(findings)}",
                        severity="MEDIUM",
                        title=f"Sensitive Hidden Form Field: name='{name}'",
                        target=page_url,
                        detail=(
                            f"A hidden input field named '{name}' was found in a form. "
                            "Hidden fields are visible in page source and can be tampered with."
                        ),
                        evidence=f"<input type='hidden' name='{name}' value='{val[:30]}...'>",
                        remediation=(
                            "Move sensitive values server-side. "
                            "Sign form values with HMAC to prevent tampering."
                        ),
                        module="frontend",
                    ))

        return findings

    # ── 4. Reverse tabnapping ─────────────────────────────────────────────────
    def _check_tabnapping(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        vulnerable: List[str] = []
        for a in soup.find_all("a", target="_blank"):
            href = a.get("href", "")
            rel  = a.get("rel", [])
            if isinstance(rel, str):
                rel = rel.split()
            rel_lower = [r.lower() for r in rel]
            if "noopener" not in rel_lower or "noreferrer" not in rel_lower:
                vulnerable.append(href[:80])
        if vulnerable:
            findings.append(Finding(
                id="FE-TABNAPPING",
                severity="LOW",
                title="Reverse Tabnapping — target='_blank' Without rel='noopener noreferrer'",
                target=page_url,
                detail=(
                    f"{len(vulnerable)} link(s) open in a new tab without rel='noopener noreferrer'. "
                    "The opened page can set window.opener.location to redirect the original tab "
                    "to a phishing page."
                ),
                evidence="\n".join(vulnerable[:6]),
                remediation="Add rel='noopener noreferrer' to all <a target='_blank'> links.",
                module="frontend",
            ))
        return findings

    # ── 5. Iframe sandbox ─────────────────────────────────────────────────────
    def _check_iframes(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        no_sandbox: List[str] = []
        for frame in soup.find_all("iframe"):
            if not frame.get("sandbox"):
                src = frame.get("src", "(no src)")
                no_sandbox.append(src[:80])
        if no_sandbox:
            findings.append(Finding(
                id="FE-IFRAME-NO-SANDBOX",
                severity="MEDIUM",
                title="iframes Loaded Without sandbox Attribute",
                target=page_url,
                detail=(
                    f"{len(no_sandbox)} iframe(s) lack the sandbox attribute. "
                    "Without sandboxing, embedded content can execute scripts, navigate the top frame, "
                    "and access the parent page's origin via postMessage."
                ),
                evidence="\n".join(no_sandbox[:5]),
                remediation=(
                    "Add sandbox='allow-scripts allow-same-origin' (or stricter) to all iframes. "
                    "Use allow-popups, allow-forms only if explicitly required."
                ),
                module="frontend",
            ))
        return findings

    # ── 6. Meta-refresh open redirect ─────────────────────────────────────────
    def _check_meta_refresh(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        for meta in soup.find_all("meta", {"http-equiv": re.compile("refresh", re.I)}):
            content = meta.get("content", "")
            url_match = re.search(r"url\s*=\s*(.+)", content, re.I)
            if url_match:
                dest = url_match.group(1).strip().strip("'\"")
                if dest.startswith("http"):
                    findings.append(Finding(
                        id="FE-META-REFRESH-REDIRECT",
                        severity="MEDIUM",
                        title="Meta-Refresh Redirect to External URL",
                        target=page_url,
                        detail=(
                            f"A <meta http-equiv='refresh'> redirects to: {dest}. "
                            "If the destination URL is user-controlled, this is an open redirect. "
                            "Meta-refresh also bypasses the Referrer-Policy header."
                        ),
                        evidence=f"<meta http-equiv='refresh' content='{content}'>",
                        remediation=(
                            "Replace meta-refresh with server-side 301/302 redirects. "
                            "Validate and allowlist redirect destinations."
                        ),
                        module="frontend",
                    ))
        return findings

    # ── 7. Mixed content ──────────────────────────────────────────────────────
    def _check_mixed_content(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        if not page_url.startswith("https://"):
            return []
        findings: List[Finding] = []
        mixed: List[str] = []

        for tag in soup.find_all(["img", "script", "link", "iframe",
                                   "audio", "video", "source", "track"]):
            src = tag.get("src") or tag.get("href") or tag.get("data") or ""
            if src.startswith("http://"):
                mixed.append(f"<{tag.name} src/href='{src[:80]}'>")

        if mixed:
            findings.append(Finding(
                id="FE-MIXED-CONTENT",
                severity="MEDIUM",
                title="Mixed Content — HTTP Resources Embedded on HTTPS Page",
                target=page_url,
                detail=(
                    f"{len(mixed)} resource(s) loaded over HTTP on an HTTPS page. "
                    "Mixed content allows network attackers to intercept and tamper with these resources, "
                    "potentially injecting malicious scripts or replacing images."
                ),
                evidence="\n".join(mixed[:6]),
                remediation=(
                    "Replace all http:// references with https:// or protocol-relative //. "
                    "Enforce with Content-Security-Policy: upgrade-insecure-requests."
                ),
                module="frontend",
            ))
        return findings

    # ── 8. Inline event handlers ──────────────────────────────────────────────
    def _check_inline_handlers(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        INLINE_EVENTS = [
            "onclick", "onerror", "onload", "onmouseover", "onmouseout",
            "onfocus", "onblur", "onchange", "onsubmit", "onkeyup",
            "onkeydown", "onkeypress",
        ]
        suspicious: List[str] = []
        for tag in soup.find_all(True):
            for event in INLINE_EVENTS:
                val = tag.get(event, "")
                if val and any(p.search(val) for p in SUSPICIOUS_HANDLER_PATTERNS):
                    suspicious.append(f"<{tag.name} {event}='{val[:80]}'>")
                    if len(suspicious) >= 8:
                        break

        if suspicious:
            findings.append(Finding(
                id="FE-INLINE-HANDLER",
                severity="MEDIUM",
                title="Inline Event Handlers With Dynamic JS Found in HTML",
                target=page_url,
                detail=(
                    f"{len(suspicious)} inline event handler(s) contain dynamic JavaScript "
                    "(DOM access, eval, fetch, storage). These bypass CSP 'unsafe-inline' mitigations "
                    "and create XSS attack surface."
                ),
                evidence="\n".join(suspicious[:5]),
                remediation=(
                    "Move all event handling to external JS files using addEventListener(). "
                    "Remove 'unsafe-inline' from your CSP once inline handlers are eliminated."
                ),
                module="frontend",
            ))
        return findings

    # ── 9. Verbose HTML comments ──────────────────────────────────────────────
    def _check_comments(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        flagged: List[str] = []
        for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
            text = str(comment).strip()
            if len(text) > 4 and COMMENT_SECRETS.search(text):
                flagged.append(text[:200])

        if flagged:
            findings.append(Finding(
                id="FE-VERBOSE-COMMENTS",
                severity="MEDIUM",
                title="Verbose / Sensitive HTML Comments Found in Page Source",
                target=page_url,
                detail=(
                    f"{len(flagged)} HTML comment(s) contain potentially sensitive keywords "
                    "(credentials, API paths, TODO/FIXME, internal IPs, staging references)."
                ),
                evidence="\n---\n".join(flagged[:4]),
                remediation=(
                    "Strip all HTML comments from production builds using your bundler "
                    "(html-minifier, webpack HtmlWebpackPlugin with removeComments:true)."
                ),
                module="frontend",
            ))
        return findings

    # ── 10. Base tag injection ────────────────────────────────────────────────
    def _check_base_tag(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        base_tags = soup.find_all("base")
        if not base_tags:
            # Check if page uses relative URLs (injection risk if attacker can inject <base>)
            relative_count = sum(
                1 for tag in soup.find_all(["a", "script", "link"])
                if (tag.get("href") or tag.get("src") or "").startswith("/")
                   and not (tag.get("href") or tag.get("src") or "").startswith("//")
            )
            if relative_count > 5:
                findings.append(Finding(
                    id="FE-BASE-TAG-MISSING",
                    severity="LOW",
                    title="Missing <base> Tag With Many Relative URLs — Base Injection Risk",
                    target=page_url,
                    detail=(
                        f"The page uses {relative_count} relative URLs but has no <base> tag. "
                        "If an attacker can inject a <base href='https://evil.com/'> tag (via stored XSS or "
                        "HTML injection in a parent context), all relative resources load from the attacker's domain."
                    ),
                    evidence=f"{relative_count} relative URL(s) found, no <base> tag",
                    remediation=(
                        "Add <base href='https://www.yourdomain.com/'> as the first tag in <head>. "
                        "This pins all relative URLs to your origin."
                    ),
                    module="frontend",
                ))
        else:
            for base in base_tags:
                href = base.get("href", "")
                if href and not href.startswith(("https://", "http://", "/")):
                    findings.append(Finding(
                        id="FE-BASE-TAG-RELATIVE",
                        severity="MEDIUM",
                        title="Relative <base> Tag — Resource Hijacking Risk",
                        target=page_url,
                        detail=f"<base href='{href}'> uses a relative path, which may resolve unexpectedly.",
                        evidence=str(base)[:200],
                        remediation="Use an absolute HTTPS URL in <base href>.",
                        module="frontend",
                    ))
        return findings

    # ── 11. Autocomplete on sensitive fields ──────────────────────────────────
    def _check_autocomplete(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        findings: List[Finding] = []
        for inp in soup.find_all("input"):
            name = inp.get("name", "") + inp.get("id", "") + inp.get("placeholder", "")
            if SENSITIVE_INPUT_NAMES.search(name):
                ac = (inp.get("autocomplete") or "").lower()
                itype = (inp.get("type") or "text").lower()
                if itype != "password" and ac not in ("off", "new-password", "current-password"):
                    findings.append(Finding(
                        id=f"FE-AUTOCOMPLETE-{name[:20].upper()}",
                        severity="LOW",
                        title=f"Sensitive Input Without autocomplete='off': name='{inp.get('name','?')}'",
                        target=page_url,
                        detail=(
                            f"Input field '{inp.get('name','?')}' appears to be sensitive "
                            "but does not have autocomplete='off'. Browsers may cache and "
                            "auto-fill sensitive values, risking exposure on shared devices."
                        ),
                        evidence=str(inp)[:200],
                        remediation=(
                            "Set autocomplete='off' on sensitive fields (SSN, card numbers, account IDs). "
                            "Note: password fields use 'new-password' or 'current-password'."
                        ),
                        module="frontend",
                    ))
        return findings

    # ── 12. Client-side template injection ───────────────────────────────────
    def _check_template_injection(self, page_url: str, html: str) -> List[Finding]:
        findings: List[Finding] = []
        for pattern, desc in TEMPLATE_PATTERNS:
            matches = pattern.findall(html)
            if matches:
                findings.append(Finding(
                    id=f"FE-TEMPLATE-{re.sub(r'[^A-Z]', '_', desc.upper())[:30]}",
                    severity="MEDIUM",
                    title=f"Client-Side Template Syntax Detected — {desc}",
                    target=page_url,
                    detail=(
                        f"Found {len(matches)} instance(s) of '{desc}' in the page. "
                        "If any of these templates receive unsanitized user input, "
                        "Client-Side Template Injection (CSTI) may allow JavaScript execution."
                    ),
                    evidence="\n".join(str(m)[:100] for m in matches[:3]),
                    remediation=(
                        "Ensure all user-supplied data is escaped before interpolation into templates. "
                        "Avoid rendering raw user content with v-html, [innerHTML], or dangerouslySetInnerHTML."
                    ),
                    module="frontend",
                ))
        return findings

    # ── 13. Clickjacking (complements header check) ───────────────────────────
    def _check_clickjacking(
        self, page_url: str, resp_headers: dict,
    ) -> List[Finding]:
        findings: List[Finding] = []
        headers_lower = {k.lower(): v for k, v in resp_headers.items()}
        xfo = headers_lower.get("x-frame-options", "")
        csp = headers_lower.get("content-security-policy", "")
        has_framing_protection = (
            "deny" in xfo.lower() or "sameorigin" in xfo.lower()
            or "frame-ancestors" in csp.lower()
        )
        if not has_framing_protection:
            findings.append(Finding(
                id="FE-CLICKJACKING",
                severity="MEDIUM",
                title="Clickjacking — No Framing Protection on Page",
                target=page_url,
                detail=(
                    "Neither X-Frame-Options nor CSP frame-ancestors restricts this page "
                    "from being embedded in an iframe. An attacker can overlay a transparent "
                    "iframe on top of a legitimate page to trick users into clicking hidden elements "
                    "(e.g., initiating a deposit, changing account settings)."
                ),
                evidence=(
                    f"X-Frame-Options: {xfo or 'not set'}\n"
                    f"CSP frame-ancestors: {'present' if 'frame-ancestors' in csp else 'not present'}"
                ),
                remediation=(
                    "Add X-Frame-Options: DENY (or SAMEORIGIN) and/or "
                    "Content-Security-Policy: frame-ancestors 'none'."
                ),
                module="frontend",
            ))
        return findings

    # ── 14. Password field over HTTP ──────────────────────────────────────────
    def _check_password_over_http(self, page_url: str, soup: BeautifulSoup) -> List[Finding]:
        if page_url.startswith("https://"):
            return []
        findings: List[Finding] = []
        for inp in soup.find_all("input", {"type": re.compile("password", re.I)}):
            findings.append(Finding(
                id="FE-PASSWORD-HTTP",
                severity="HIGH",
                title="Password Field on Non-HTTPS Page",
                target=page_url,
                detail=(
                    "A password input was found on a page served over HTTP. "
                    "Credentials submitted through this form travel in cleartext "
                    "and are trivially interceptable by network attackers."
                ),
                evidence=f"HTTP page: {page_url} | {str(inp)[:150]}",
                remediation=(
                    "Serve all pages containing credential forms exclusively over HTTPS. "
                    "Implement HSTS to prevent downgrade attacks."
                ),
                module="frontend",
            ))
            break   # one finding per page is enough
        return findings

    # ── 15. CSP analysis (basic) ──────────────────────────────────────────────
    def _check_csp_quality(self, page_url: str, resp_headers: dict) -> List[Finding]:
        findings: List[Finding] = []
        headers_lower = {k.lower(): v for k, v in resp_headers.items()}
        csp = headers_lower.get("content-security-policy", "")
        if not csp:
            return findings   # missing CSP handled by headers module
        issues: List[str] = []
        if "'unsafe-inline'" in csp:
            issues.append("'unsafe-inline' allows inline script/style execution, negating XSS protection")
        if "'unsafe-eval'" in csp:
            issues.append("'unsafe-eval' allows eval() and new Function(), negating XSS protection")
        if "data:" in csp and "script-src" in csp:
            issues.append("'data:' in script-src allows data-URI script injection")
        if re.search(r"(https?://\*|http://\*\.)", csp):
            issues.append("Wildcard host in CSP allows loading scripts from any subdomain")
        if issues:
            findings.append(Finding(
                id="FE-CSP-WEAK",
                severity="MEDIUM",
                title="Content-Security-Policy Contains Unsafe Directives",
                target=page_url,
                detail=(
                    "A CSP header is present but contains directives that weaken its protection:\n"
                    + "\n".join(f"  • {i}" for i in issues)
                ),
                evidence=f"Content-Security-Policy: {csp[:300]}",
                remediation=(
                    "Remove 'unsafe-inline', 'unsafe-eval', and wildcard hosts from CSP. "
                    "Use nonces or hashes for inline scripts. "
                    "Test with https://csp-evaluator.withgoogle.com"
                ),
                module="frontend",
            ))
        return findings

    # ── Main scan ─────────────────────────────────────────────────────────────
    def scan(self, base_url: str) -> List[Finding]:
        all_findings: List[Finding] = []
        pages_checked = 0

        for path in PAGES_TO_CRAWL:
            url = base_url.rstrip("/") + path
            resp = self._fetch(url)
            if resp is None or resp.status_code not in (200, 301, 302):
                continue
            if pages_checked == 0:
                print(f"  [*] Scanning frontend on {url} …")

            # Use final (redirected) URL
            final_url = resp.url
            html = resp.text
            soup = BeautifulSoup(html, "html.parser")
            resp_headers = dict(resp.headers)

            all_findings.extend(self._check_sri(final_url, soup))
            all_findings.extend(self._check_forms(final_url, soup))
            all_findings.extend(self._check_tabnapping(final_url, soup))
            all_findings.extend(self._check_iframes(final_url, soup))
            all_findings.extend(self._check_meta_refresh(final_url, soup))
            all_findings.extend(self._check_mixed_content(final_url, soup))
            all_findings.extend(self._check_inline_handlers(final_url, soup))
            all_findings.extend(self._check_comments(final_url, soup))
            all_findings.extend(self._check_base_tag(final_url, soup))
            all_findings.extend(self._check_autocomplete(final_url, soup))
            all_findings.extend(self._check_template_injection(final_url, html))
            all_findings.extend(self._check_clickjacking(final_url, resp_headers))
            all_findings.extend(self._check_password_over_http(final_url, soup))
            all_findings.extend(self._check_csp_quality(final_url, resp_headers))

            pages_checked += 1

        # Deduplicate by (id, target) so we don't spam repeated findings
        seen: set = set()
        unique: List[Finding] = []
        for f in all_findings:
            key = (f.id.split("-")[:-1].__str__(), f.target)   # group by base-id
            if key not in seen:
                seen.add(key)
                unique.append(f)

        print(f"  [+] Frontend scan complete — {pages_checked} page(s), {len(unique)} finding(s)")
        return unique
