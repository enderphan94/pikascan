"""
Authentication & session security scanner.

Checks:
  1. Account enumeration via distinct login error codes/messages
  2. Rate limiting on auth endpoints (rapid-fire requests)
  3. Session token format / entropy
  4. Insecure email-change flow (new-email-only OTP)
  5. Hidden login / staging access endpoints
  6. Login error field disclosure (hackCount, hackLimit, class names)
  7. Password reset flow — user enumeration
"""
import base64
import time
from typing import Dict, List, Optional, Tuple

import requests
import urllib3

from . import Finding

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class AuthScanner:
    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    # ── Helpers ───────────────────────────────────────────────────────────────
    def _headers(self, basic_auth: Optional[str] = None, session: Optional[str] = None) -> Dict:
        h = {"User-Agent": "Mozilla/5.0 pikascan/1.0", "Content-Type": "application/json"}
        if basic_auth:
            encoded = base64.b64encode(basic_auth.encode()).decode()
            h["Authorization"] = f"Basic {encoded}"
        if session:
            h["Cookie"] = f"JSESSIONID={session}"
        return h

    def _post(self, url: str, payload: Dict, headers: Dict) -> Tuple[int, Dict, Dict]:
        try:
            resp = requests.post(url, json=payload, headers=headers,
                                 timeout=self.timeout, verify=False,
                                 allow_redirects=False)
            try:
                body = resp.json()
            except Exception:
                body = {"_raw": resp.text[:500]}
            return resp.status_code, body, dict(resp.headers)
        except Exception as exc:
            return 0, {"_error": str(exc)}, {}

    def _get(self, url: str, headers: Dict) -> Tuple[int, Dict, Dict]:
        try:
            resp = requests.get(url, headers=headers,
                                timeout=self.timeout, verify=False,
                                allow_redirects=False)
            try:
                body = resp.json()
            except Exception:
                body = {"_raw": resp.text[:500]}
            return resp.status_code, body, dict(resp.headers)
        except Exception as exc:
            return 0, {"_error": str(exc)}, {}

    # ── 1. Account enumeration ────────────────────────────────────────────────
    def _check_account_enumeration(
        self, base_url: str, login_url: str,
        username: Optional[str], basic_auth: Optional[str],
    ) -> List[Finding]:
        findings: List[Finding] = []
        headers = self._headers(basic_auth)
        dummy_email = "definitely_does_not_exist_xyzabc@pikascan-probe.invalid"

        # Probe 1: non-existent account
        s1, b1, _ = self._post(login_url,
                               {"email": dummy_email, "password": "Probe!123"},
                               headers)

        # Probe 2: valid account (if username provided) with wrong password
        s2, b2 = None, {}
        if username:
            s2, b2, _ = self._post(login_url,
                                   {"email": username, "password": "PIKASCAN_WRONG_PASS_xYz!"},
                                   headers)

        err1 = b1.get("error", "") or b1.get("message", "")
        code1 = b1.get("errorCode", b1.get("error_code", ""))
        err2 = b2.get("error", "") or b2.get("message", "")
        code2 = b2.get("errorCode", b2.get("error_code", ""))

        # Flag if errors / codes differ between existing vs non-existing account
        enumerable = False
        if err1 != err2 and username:
            enumerable = True
        if code1 != code2 and username:
            enumerable = True
        # Even without a known username — flag if error reveals "not found"
        user_not_found_hints = ["notfound", "not found", "no user", "usernotfound",
                                 "does not exist", "invalid email", "no account"]
        if any(h in str(err1).lower() for h in user_not_found_hints):
            enumerable = True

        if enumerable or any(h in str(err1).lower() for h in user_not_found_hints):
            findings.append(Finding(
                id="AUTH-ENUM-LOGIN",
                severity="CRITICAL",
                title="Account Enumeration via Login Error Code Differentiation",
                target=login_url,
                detail=(
                    "The login endpoint returns different error messages or codes depending on "
                    "whether the submitted email exists in the system, allowing silent enumeration "
                    "of all registered accounts with a single request per email address."
                ),
                evidence=(
                    f"Non-existent account → error='{err1}' errorCode={code1}\n"
                    f"Valid account (wrong pass) → error='{err2}' errorCode={code2}"
                ),
                remediation=(
                    "Return a single generic error for both cases: 'Invalid email or password.' "
                    "Remove errorCode, hackCount, and hackLimit from all client-facing responses."
                ),
                module="auth",
            ))

        # Flag internal field disclosure (hackCount, hackLimit, class names)
        for resp_body in (b1, b2):
            if "hackCount" in str(resp_body) or "hackLimit" in str(resp_body):
                findings.append(Finding(
                    id="AUTH-INTERNAL-FIELDS",
                    severity="MEDIUM",
                    title="Internal Auth State Fields Leaked in Login Response",
                    target=login_url,
                    detail=(
                        "The login error response exposes internal fields such as 'hackCount' "
                        "and 'hackLimit', revealing remaining failed-attempt budget to attackers."
                    ),
                    evidence=str(resp_body)[:300],
                    remediation="Remove hackCount, hackLimit, and all internal state fields from error responses.",
                    module="auth",
                ))
                break

        # Flag exception class names in responses
        for resp_body in (b1, b2):
            raw = str(resp_body)
            for kw in ("Exception", "Error", "Stacktrace", "at com.", "at org."):
                if kw in raw:
                    findings.append(Finding(
                        id="AUTH-EXCEPTION-DISCLOSURE",
                        severity="MEDIUM",
                        title="Internal Exception / Class Name Disclosed in Auth Response",
                        target=login_url,
                        detail=(
                            "The login endpoint exposes internal Java/Spring exception class names "
                            "in its error responses, revealing backend technology and aiding attackers."
                        ),
                        evidence=raw[:300],
                        remediation=(
                            "Use a global @ControllerAdvice or @ExceptionHandler to sanitize all "
                            "error responses. Never expose internal class names to clients."
                        ),
                        module="auth",
                    ))
                    break

        return findings

    # ── 2. Rate limiting ──────────────────────────────────────────────────────
    def _check_rate_limiting(
        self, login_url: str, basic_auth: Optional[str],
        probe_count: int = 12,
    ) -> List[Finding]:
        findings: List[Finding] = []
        headers = self._headers(basic_auth)
        headers.pop("Content-Type", None)   # plain GET for hidden/login ping

        blocked = False
        statuses: List[int] = []

        for _ in range(probe_count):
            try:
                r = requests.post(
                    login_url,
                    json={"email": "ratetest@probe.invalid", "password": "probe"},
                    headers={**headers, "Content-Type": "application/json"},
                    timeout=self.timeout, verify=False,
                )
                statuses.append(r.status_code)
                if r.status_code in (429, 503):
                    blocked = True
                    break
            except Exception:
                break

        if not blocked and len(statuses) >= probe_count:
            findings.append(Finding(
                id="AUTH-NO-RATE-LIMIT",
                severity="HIGH",
                title="No Rate Limiting on Authentication Endpoint",
                target=login_url,
                detail=(
                    f"Sent {probe_count} rapid consecutive requests — all returned "
                    f"HTTP {set(statuses)} with no throttling, CAPTCHA, or IP block. "
                    "Enables credential stuffing across all accounts."
                ),
                evidence=f"Status codes: {statuses}",
                remediation=(
                    "Implement IP-based rate limiting (max 10–20 attempts per IP per 15 min). "
                    "Add CAPTCHA after 3 failed attempts. "
                    "Consider Cloudflare Bot Management for auth endpoints."
                ),
                module="auth",
            ))
        return findings

    # ── 3. Session token analysis ─────────────────────────────────────────────
    def _analyze_session_token(
        self, base_url: str, username: Optional[str],
        password: Optional[str], basic_auth: Optional[str],
    ) -> List[Finding]:
        findings: List[Finding] = []
        if not (username and password):
            return findings

        login_url = base_url.rstrip("/") + "/api/login"
        headers = self._headers(basic_auth)
        sess = requests.Session()
        try:
            resp = sess.post(login_url, json={"email": username, "password": password},
                             headers=headers, timeout=self.timeout, verify=False)
        except Exception:
            return findings

        session_cookies = [c for c in sess.cookies if "session" in c.name.lower()
                           or "jsessionid" in c.name.lower()
                           or "token" in c.name.lower()]

        for c in session_cookies:
            issues: List[str] = []
            if not c.secure:
                issues.append("Missing Secure flag")
            if not c.has_nonstandard_attr("HttpOnly"):
                issues.append("Missing HttpOnly flag")
            samesite = (c._rest or {}).get("SameSite") or c.has_nonstandard_attr("SameSite")
            if not samesite:
                issues.append("Missing SameSite attribute")

            if issues:
                findings.append(Finding(
                    id=f"AUTH-COOKIE-{c.name.upper()}",
                    severity="HIGH",
                    title=f"Session Cookie Missing Security Flags: {c.name}",
                    target=login_url,
                    detail=(
                        f"The '{c.name}' session cookie is set without: {', '.join(issues)}. "
                        "Missing HttpOnly allows XSS to steal the token. "
                        "Missing Secure allows transmission over HTTP. "
                        "Missing SameSite enables CSRF attacks."
                    ),
                    evidence=f"Set-Cookie: {c.name}={c.value[:20]}… (flags: {issues})",
                    remediation=(
                        f"Set the cookie with all flags: "
                        f"{c.name}=<value>; Secure; HttpOnly; SameSite=Strict; Path=/"
                    ),
                    module="auth",
                ))

            # Try to decode token (base64 UUID pattern — low entropy indicator)
            try:
                decoded = base64.b64decode(c.value + "==").decode("utf-8", errors="replace")
                if "-" in decoded and len(decoded) == 36:
                    findings.append(Finding(
                        id=f"AUTH-TOKEN-FORMAT-{c.name.upper()}",
                        severity="LOW",
                        title=f"Session Token is Base64-Encoded UUID: {c.name}",
                        target=login_url,
                        detail=(
                            f"The '{c.name}' token is a base64-encoded UUID ({decoded}). "
                            "While UUIDv4 has sufficient entropy, the predictable encoding "
                            "format makes token brute-force analysis easier. "
                            "Consider opaque tokens generated by a CSPRNG."
                        ),
                        evidence=f"{c.name}={c.value} → decoded: {decoded}",
                        remediation="Use cryptographically random opaque session tokens instead of encoded UUIDs.",
                        module="auth",
                    ))
            except Exception:
                pass

        return findings

    # ── 4. Email change flow ──────────────────────────────────────────────────
    def _check_email_change_flow(
        self, base_url: str, basic_auth: Optional[str],
        session: Optional[str],
    ) -> List[Finding]:
        """
        Flag the weak email-change flow pattern: OTP sent only to new email,
        no current-email confirmation, no password re-entry required.
        This cannot be fully automated without credentials but we flag the
        endpoint existence and document the design flaw.
        """
        findings: List[Finding] = []
        if not session:
            return findings

        candidate_urls = [
            base_url.rstrip("/") + "/api/player",
            base_url.rstrip("/") + "/api/player/email",
            base_url.rstrip("/") + "/api/account/email",
            base_url.rstrip("/") + "/api/user/email",
        ]
        headers = self._headers(basic_auth, session)

        for url in candidate_urls:
            try:
                # Probe with OPTIONS to see if email-change is allowed
                r = requests.options(url, headers=headers, timeout=self.timeout, verify=False)
                allow = r.headers.get("Allow", "")
                if any(m in allow.upper() for m in ("PUT", "PATCH", "POST")):
                    findings.append(Finding(
                        id="AUTH-EMAIL-CHANGE-FLOW",
                        severity="MEDIUM",
                        title="Insecure Email Change Flow — Verify New-Email-Only OTP",
                        target=url,
                        detail=(
                            "The email change endpoint accepts write methods (PUT/PATCH/POST). "
                            "If the platform only sends an OTP to the NEW email address and does "
                            "not require confirmation from the CURRENT email, an attacker with "
                            "temporary session access (CSRF, stolen cookie, unattended device) "
                            "can permanently hijack the account by changing the email to one they "
                            "control, then triggering a password reset."
                        ),
                        evidence=(
                            f"OPTIONS {url} → Allow: {allow}\n"
                            "Manual verification required: confirm OTP is sent to CURRENT email "
                            "AND the change requires current-email approval before proceeding."
                        ),
                        remediation=(
                            "Implement dual-confirmation: (1) send approval OTP/link to CURRENT email first, "
                            "(2) only after approval, send verification to NEW email. "
                            "Also require current password re-entry before any email change. "
                            "Send a security notification to the original email after the change."
                        ),
                        module="auth",
                    ))
                    break
            except Exception:
                continue
        return findings

    # ── 5. Hidden / staging endpoints ─────────────────────────────────────────
    def _check_hidden_endpoints(
        self, base_url: str, basic_auth: Optional[str],
    ) -> List[Finding]:
        findings: List[Finding] = []
        headers = self._headers(basic_auth)
        candidates = [
            "/en/hidden/login",
            "/hidden/login",
            "/admin/login",
            "/api/hidden-login",
            "/staging/login",
            "/dev/login",
        ]

        for path in candidates:
            url = base_url.rstrip("/") + path
            try:
                r = requests.get(url, headers=headers, timeout=self.timeout,
                                 verify=False, allow_redirects=False)
                if r.status_code in (200, 302, 401, 403):
                    findings.append(Finding(
                        id=f"AUTH-HIDDEN-{path.replace('/', '_').upper()}",
                        severity="MEDIUM",
                        title=f"Hidden / Staging Login Endpoint Found: {path}",
                        target=url,
                        detail=(
                            f"A non-standard login endpoint was found at '{path}' "
                            f"(HTTP {r.status_code}). These endpoints are often less hardened "
                            "than the main login, may lack rate limiting, and can bypass "
                            "client-side access controls via cookie manipulation."
                        ),
                        evidence=f"GET {url} → HTTP {r.status_code}",
                        remediation=(
                            "Apply the same rate limiting, CAPTCHA, and lockout policies to "
                            "hidden/staging auth endpoints as the main login. "
                            "Move access control server-side — never rely on client-side cookies."
                        ),
                        module="auth",
                    ))
            except Exception:
                continue
        return findings

    # ── 6. CSRF token presence ────────────────────────────────────────────────
    def _check_csrf(self, base_url: str, basic_auth: Optional[str]) -> List[Finding]:
        findings: List[Finding] = []
        headers = self._headers(basic_auth)
        try:
            resp = requests.get(base_url, headers=headers, timeout=self.timeout,
                                verify=False, allow_redirects=True)
            csrf_hints = [
                "csrf", "xsrf", "csrftoken", "x-csrf-token",
                "_token", "authenticity_token",
            ]
            body_lower = resp.text.lower()
            has_csrf_in_body = any(h in body_lower for h in csrf_hints)
            has_csrf_in_headers = any(
                h in k.lower() for k in resp.headers for h in csrf_hints
            )

            if not has_csrf_in_body and not has_csrf_in_headers:
                findings.append(Finding(
                    id="AUTH-NO-CSRF",
                    severity="HIGH",
                    title="No CSRF Token Detected on Any Endpoint",
                    target=base_url,
                    detail=(
                        "No CSRF token was found in the main page HTML or response headers. "
                        "Combined with session cookies lacking SameSite attributes, "
                        "all state-changing API endpoints are vulnerable to cross-site "
                        "request forgery — allowing an attacker to forge authenticated "
                        "requests on behalf of a logged-in user."
                    ),
                    evidence="No 'csrf', 'xsrf', or '_token' found in page HTML or headers.",
                    remediation=(
                        "Implement synchronizer token pattern: embed CSRF token in HTML "
                        "(e.g., <meta name='csrf-token'>) and validate it server-side on "
                        "every POST/PUT/PATCH/DELETE. As a secondary control set SameSite=Strict "
                        "on all session cookies."
                    ),
                    module="auth",
                ))
        except Exception:
            pass
        return findings

    # ── Main scan ─────────────────────────────────────────────────────────────
    def scan(
        self,
        base_url: str,
        login_url: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        basic_auth: Optional[str] = None,
        session: Optional[str] = None,
    ) -> List[Finding]:
        findings: List[Finding] = []
        if not login_url:
            login_url = base_url.rstrip("/") + "/api/login"

        print(f"  [*] Testing auth endpoints on {base_url} …")

        print("  [*] Account enumeration check …")
        findings.extend(self._check_account_enumeration(
            base_url, login_url, username, basic_auth))

        print("  [*] Rate limiting check …")
        findings.extend(self._check_rate_limiting(login_url, basic_auth))

        print("  [*] Session token analysis …")
        findings.extend(self._analyze_session_token(
            base_url, username, password, basic_auth))

        print("  [*] Email change flow check …")
        findings.extend(self._check_email_change_flow(base_url, basic_auth, session))

        print("  [*] Hidden endpoint discovery …")
        findings.extend(self._check_hidden_endpoints(base_url, basic_auth))

        print("  [*] CSRF token check …")
        findings.extend(self._check_csrf(base_url, basic_auth))

        print(f"  [+] Auth scan complete — {len(findings)} finding(s)")
        return findings
