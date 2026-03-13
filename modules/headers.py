"""
Security header & cookie attribute scanner.
Checks every HTTP response header against the security baseline and
inspects all Set-Cookie headers for missing Secure / HttpOnly / SameSite flags.
"""
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests
import urllib3

from . import Finding

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

HEADERS_UA = {"User-Agent": "Mozilla/5.0 pikascan/1.0"}

# ─────────────────────────────────────────────────────────────────────────────
# Security headers baseline
# (header-name, severity-if-missing, description)
# ─────────────────────────────────────────────────────────────────────────────
REQUIRED_HEADERS: List[Tuple[str, str, str]] = [
    (
        "Content-Security-Policy", "HIGH",
        "Prevents XSS, data injection, and mixed-content attacks. "
        "Without CSP, injected scripts execute freely in the browser.",
    ),
    (
        "Strict-Transport-Security", "HIGH",
        "Forces HTTPS for all future connections. "
        "Missing HSTS allows downgrade attacks and cookie theft over HTTP.",
    ),
    (
        "X-Frame-Options", "MEDIUM",
        "Prevents the page from being embedded in iframes (clickjacking). "
        "Superseded by CSP frame-ancestors but still required for older browsers.",
    ),
    (
        "X-Content-Type-Options", "LOW",
        "Prevents MIME-type sniffing. Should be set to 'nosniff'.",
    ),
    (
        "Referrer-Policy", "LOW",
        "Controls how much referrer information is sent with requests. "
        "Recommended: 'strict-origin-when-cross-origin'.",
    ),
    (
        "Permissions-Policy", "LOW",
        "Restricts access to sensitive browser features (camera, microphone, geolocation).",
    ),
    (
        "Cross-Origin-Opener-Policy", "MEDIUM",
        "Prevents cross-origin windows from accessing the global object. "
        "Recommended: 'same-origin'.",
    ),
    (
        "Cross-Origin-Resource-Policy", "MEDIUM",
        "Controls which origins can load the resource. "
        "Recommended: 'same-origin' or 'same-site'.",
    ),
]

# ─────────────────────────────────────────────────────────────────────────────
# Insecure header values to flag
# ─────────────────────────────────────────────────────────────────────────────
INSECURE_VALUES: List[Tuple[str, str, str, str]] = [
    (
        "Access-Control-Allow-Origin", "*", "HIGH",
        "Wildcard CORS allows any origin to read responses — "
        "dangerous when combined with Access-Control-Allow-Credentials: true.",
    ),
    (
        "Access-Control-Allow-Credentials", "true", "HIGH",
        "Sending credentials cross-origin. Ensure ACAO is never '*' when this is set.",
    ),
    (
        "X-Powered-By", None, "LOW",
        "X-Powered-By discloses backend technology stack. Remove this header.",
    ),
    (
        "Server", None, "LOW",
        "Server header discloses web server software and version. Remove or obscure.",
    ),
]


class HeaderScanner:
    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    # ── Fetch response ────────────────────────────────────────────────────────
    def _fetch(self, url: str) -> "Optional[requests.Response]":
        for scheme in ("https", "http"):
            target = url if url.startswith("http") else f"{scheme}://{url}"
            try:
                return requests.get(
                    target,
                    timeout=self.timeout,
                    allow_redirects=True,
                    headers=HEADERS_UA,
                    verify=False,
                )
            except Exception:
                continue
        return None

    # ── Missing security headers ──────────────────────────────────────────────
    def _check_missing(self, url: str, resp_headers: Dict) -> List[Finding]:
        findings: List[Finding] = []
        lower_headers = {k.lower(): v for k, v in resp_headers.items()}

        for hdr_name, severity, description in REQUIRED_HEADERS:
            if hdr_name.lower() not in lower_headers:
                findings.append(Finding(
                    id=f"HDR-MISSING-{hdr_name.upper().replace('-', '_')}",
                    severity=severity,
                    title=f"Missing Security Header: {hdr_name}",
                    target=url,
                    detail=description,
                    evidence=f"Header '{hdr_name}' not present in HTTP response.",
                    remediation=f"Add '{hdr_name}' to all HTTP responses via your web server or CDN configuration.",
                    module="headers",
                ))
        return findings

    # ── Insecure header values ────────────────────────────────────────────────
    def _check_insecure_values(self, url: str, resp_headers: Dict) -> List[Finding]:
        findings: List[Finding] = []
        lower_headers = {k.lower(): v for k, v in resp_headers.items()}

        acao = lower_headers.get("access-control-allow-origin", "")
        acac = lower_headers.get("access-control-allow-credentials", "")

        # Wildcard CORS + credentials combo
        if acao == "*" and acac.lower() == "true":
            findings.append(Finding(
                id="HDR-CORS-WILDCARD-CREDENTIALS",
                severity="HIGH",
                title="CORS Wildcard + Allow-Credentials: true — Invalid and Dangerous",
                target=url,
                detail=(
                    "Setting Access-Control-Allow-Origin: * combined with "
                    "Access-Control-Allow-Credentials: true is invalid per the CORS spec "
                    "but accepted by some implementations. It allows any origin to make "
                    "credentialed cross-origin requests and read the response."
                ),
                evidence=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                remediation=(
                    "Set ACAO to the specific trusted origin (e.g., https://www.yourdomain.com). "
                    "Never combine wildcard ACAO with Allow-Credentials: true."
                ),
                module="headers",
            ))
        elif acao == "*":
            findings.append(Finding(
                id="HDR-CORS-WILDCARD",
                severity="MEDIUM",
                title="CORS Wildcard: Access-Control-Allow-Origin: *",
                target=url,
                detail="Any origin can read responses from this endpoint without restrictions.",
                evidence=f"Access-Control-Allow-Origin: *",
                remediation="Restrict ACAO to specific trusted origins instead of using wildcard.",
                module="headers",
            ))

        for hdr_name, bad_value, severity, description in INSECURE_VALUES:
            key = hdr_name.lower()
            val = lower_headers.get(key)
            if val is None:
                continue
            if bad_value is None or bad_value.lower() in val.lower():
                # Skip CORS ones already handled above
                if hdr_name.startswith("Access-Control"):
                    continue
                findings.append(Finding(
                    id=f"HDR-INSECURE-{hdr_name.upper().replace('-', '_')}",
                    severity=severity,
                    title=f"Insecure Header Value: {hdr_name}: {val[:80]}",
                    target=url,
                    detail=description,
                    evidence=f"{hdr_name}: {val}",
                    remediation=f"Remove or sanitize the '{hdr_name}' header from responses.",
                    module="headers",
                ))
        return findings

    # ── Cookie attribute checks ───────────────────────────────────────────────
    def _check_cookies(self, url: str, set_cookie_headers: List[str]) -> List[Finding]:
        findings: List[Finding] = []

        for raw in set_cookie_headers:
            parts = [p.strip() for p in raw.split(";")]
            if not parts:
                continue
            cookie_name = parts[0].split("=")[0].strip()
            lower_parts = [p.lower() for p in parts]

            is_session = any(kw in cookie_name.lower()
                             for kw in ("session", "jsessionid", "token", "auth", "sid"))

            missing: List[str] = []
            if "secure" not in lower_parts:
                missing.append("Secure")
            if "httponly" not in lower_parts:
                missing.append("HttpOnly")

            samesite = next((p for p in lower_parts if p.startswith("samesite")), None)
            if samesite is None:
                missing.append("SameSite")
            elif "none" in samesite:
                missing.append("SameSite=None (insecure for sensitive cookies)")

            if missing:
                sev = "HIGH" if is_session else "MEDIUM"
                findings.append(Finding(
                    id=f"COOKIE-FLAGS-{cookie_name}",
                    severity=sev,
                    title=f"Cookie Missing Security Flags: {cookie_name}",
                    target=url,
                    detail=(
                        f"Cookie '{cookie_name}' is missing: {', '.join(missing)}. "
                        f"{'This is a session/auth cookie — high risk.' if is_session else ''}"
                    ),
                    evidence=f"Set-Cookie: {raw[:150]}",
                    remediation=(
                        f"Set the cookie with all security attributes: "
                        f"{cookie_name}=<value>; Secure; HttpOnly; SameSite=Strict; Path=/"
                    ),
                    module="headers",
                ))
        return findings

    # ── Main scan ─────────────────────────────────────────────────────────────
    def scan(self, base_url: str) -> List[Finding]:
        print(f"  [*] Fetching headers from {base_url} …")
        resp = self._fetch(base_url)
        if resp is None:
            print(f"  [!] Could not reach {base_url}")
            return []

        print(f"  [+] HTTP {resp.status_code} from {resp.url}")
        findings: List[Finding] = []

        findings.extend(self._check_missing(base_url, resp.headers))
        findings.extend(self._check_insecure_values(base_url, resp.headers))

        # Collect all Set-Cookie headers
        set_cookies: List[str] = []
        for k, v in resp.headers.items():
            if k.lower() == "set-cookie":
                set_cookies.append(v)
        # requests merges multi-value headers; split on raw response if needed
        raw_sc = resp.headers.get("Set-Cookie", "")
        if raw_sc and raw_sc not in set_cookies:
            set_cookies.append(raw_sc)

        # Also probe /api/login or /login to capture session cookie attributes
        login_urls = [
            base_url.rstrip("/") + "/api/login",
            base_url.rstrip("/") + "/login",
        ]
        for lurl in login_urls:
            try:
                lr = requests.post(
                    lurl,
                    json={"email": "probe@example.com", "password": "probe"},
                    timeout=self.timeout,
                    headers=HEADERS_UA,
                    verify=False,
                    allow_redirects=False,
                )
                for k, v in lr.headers.items():
                    if k.lower() == "set-cookie" and v not in set_cookies:
                        set_cookies.append(v)
            except Exception:
                pass

        findings.extend(self._check_cookies(base_url, set_cookies))
        print(f"  [+] Header scan complete — {len(findings)} finding(s)")
        return findings
