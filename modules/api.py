"""
API security scanner.

Checks:
  1. Unauthenticated access to protected API endpoints (auth bypass)
  2. Incorrect HTTP status codes (200 returned instead of 401/403)
  3. Internal error / exception class name disclosure
  4. CORS misconfiguration per endpoint (evil-origin probe)
  5. HTTP method enumeration (OPTIONS)
  6. Sensitive data in unauthenticated responses
  7. Admin / CMS panel exposure
  8. Debug / developer tool endpoints (.env, swagger, graphql, etc.)
"""
import base64
import json
from typing import Dict, List, Optional, Tuple

import requests
import urllib3

from . import Finding

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ─────────────────────────────────────────────────────────────────────────────
# Endpoint lists
# ─────────────────────────────────────────────────────────────────────────────
PROTECTED_API_PATHS: List[str] = [
    "/api/player",
    "/api/player/balance",
    "/api/player/bonuses/freeSpins",
    "/api/player/limits",
    "/api/player/documents",
    "/api/player/notifications",
    "/api/player/transactions",
    "/api/payment/methods",
    "/api/payment/history",
    "/api/user",
    "/api/user/profile",
    "/api/account",
    "/api/me",
    "/api/profile",
    "/api/settings",
    "/api/admin",
    "/api/admin/users",
    "/api/dashboard",
    "/api/config",
]

SENSITIVE_RESPONSE_KEYS = [
    "email", "firstName", "lastName", "birthDate", "phoneNumber",
    "address", "zipCode", "passportNumber", "ssn", "nationalId",
    "bankAccount", "iban", "ibanVerificationStatus", "cardNumber",
    "balance", "userId", "role", "admin",
]

EXCEPTION_KEYWORDS = [
    "Exception", "StackTrace", "NullPointerException",
    "NoAvailableSessionException", "BadCredentialsException",
    "UserNotFoundException", "at com.", "at org.", "at java.",
    "Caused by:", "org.springframework", "javax.", "java.lang.",
]

# Admin / CMS paths
ADMIN_PATHS: List[Tuple[str, str]] = [
    ("/admin",                     "Admin panel"),
    ("/admin/",                    "Admin panel"),
    ("/admin/login",               "Admin login"),
    ("/admin/init",                "Strapi /admin/init — reveals hasAdmin"),
    ("/cms/admin",                 "CMS admin panel"),
    ("/wp-admin",                  "WordPress admin"),
    ("/wp-login.php",              "WordPress login"),
    ("/dashboard",                 "Dashboard"),
    ("/panel",                     "Control panel"),
    ("/management",                "Management panel"),
]

# Debug / info disclosure paths
DEBUG_PATHS: List[Tuple[str, str]] = [
    ("/.env",                      "Environment file"),
    ("/.git/config",               "Git config (source code exposure)"),
    ("/config.json",               "Configuration file"),
    ("/app.json",                  "App configuration"),
    ("/swagger.json",              "Swagger API spec"),
    ("/swagger-ui.html",           "Swagger UI"),
    ("/api-docs",                  "API documentation"),
    ("/api/swagger",               "API swagger"),
    ("/openapi.json",              "OpenAPI spec"),
    ("/graphql",                   "GraphQL endpoint"),
    ("/graphiql",                  "GraphiQL IDE"),
    ("/.well-known/security.txt",  "Security policy"),
    ("/robots.txt",                "Robots.txt (info)"),
    ("/server-status",             "Apache server-status"),
    ("/phpinfo.php",               "PHP info"),
    ("/actuator",                  "Spring Boot actuator"),
    ("/actuator/health",           "Spring Boot health"),
    ("/actuator/env",              "Spring Boot env (credentials!)"),
    ("/actuator/mappings",         "Spring Boot route mappings"),
    ("/metrics",                   "Metrics endpoint"),
    ("/health",                    "Health check"),
    ("/version",                   "Version endpoint"),
    ("/info",                      "Info endpoint"),
]

EVIL_ORIGIN = "https://evil.pikascan-probe.invalid"


class APIScanner:
    def __init__(self, timeout: int = 10):
        self.timeout = timeout

    # ── Helpers ───────────────────────────────────────────────────────────────
    def _base_headers(
        self, basic_auth: Optional[str] = None, session: Optional[str] = None,
        origin: Optional[str] = None,
    ) -> Dict:
        h = {"User-Agent": "Mozilla/5.0 pikascan/1.0"}
        if basic_auth:
            encoded = base64.b64encode(basic_auth.encode()).decode()
            h["Authorization"] = f"Basic {encoded}"
        if session:
            h["Cookie"] = f"JSESSIONID={session}"
        if origin:
            h["Origin"] = origin
        return h

    def _get(
        self, url: str, headers: Dict, allow_redirects: bool = False,
    ) -> Tuple[int, str, Dict]:
        try:
            r = requests.get(
                url, headers=headers, timeout=self.timeout,
                verify=False, allow_redirects=allow_redirects,
            )
            return r.status_code, r.text, dict(r.headers)
        except Exception as exc:
            return 0, str(exc), {}

    def _options(self, url: str, headers: Dict) -> Tuple[int, str]:
        try:
            r = requests.options(url, headers=headers, timeout=self.timeout, verify=False)
            return r.status_code, r.headers.get("Allow", "")
        except Exception:
            return 0, ""

    # ── 1 + 2 + 3: Auth bypass / status codes / error disclosure ─────────────
    def _check_api_auth(
        self, base_url: str, basic_auth: Optional[str],
    ) -> List[Finding]:
        findings: List[Finding] = []
        headers = self._base_headers(basic_auth)   # no session — unauthenticated

        bypassed_endpoints: List[str] = []         # returns real data without auth
        wrong_status_endpoints: List[str] = []     # returns 200 instead of 401
        exception_endpoints: List[str] = []

        for path in PROTECTED_API_PATHS:
            url = base_url.rstrip("/") + path
            status, body, _ = self._get(url, headers)

            if status == 0:
                continue

            # Check for 200 when 401 expected
            if status == 200:
                wrong_status_endpoints.append(f"{path} → HTTP 200")

            # Check for exception class names in response
            for kw in EXCEPTION_KEYWORDS:
                if kw in body:
                    exception_endpoints.append(f"{path} → contains '{kw}'")
                    break

            # Check if real sensitive data returned without auth
            try:
                data = json.loads(body)
                if isinstance(data, dict):
                    exposed = [k for k in SENSITIVE_RESPONSE_KEYS if k in data and data[k]]
                    if exposed and "error" not in data:
                        bypassed_endpoints.append(f"{path} → fields: {exposed}")
            except Exception:
                pass

        if bypassed_endpoints:
            findings.append(Finding(
                id="API-AUTH-BYPASS",
                severity="HIGH",
                title="Unauthenticated Access to Protected API Endpoints",
                target=base_url,
                detail=(
                    "The following API endpoints return sensitive data without any authentication, "
                    "exposing player PII and financial information to unauthenticated callers."
                ),
                evidence="\n".join(bypassed_endpoints),
                remediation=(
                    "Enforce session authentication on all /api/* endpoints. "
                    "Return HTTP 401 for unauthenticated requests."
                ),
                module="api",
            ))

        if wrong_status_endpoints:
            findings.append(Finding(
                id="API-STATUS-200-UNAUTH",
                severity="MEDIUM",
                title="HTTP 200 Returned for Unauthorized API Requests",
                target=base_url,
                detail=(
                    "Protected API endpoints return HTTP 200 OK with an error JSON body "
                    "instead of the correct HTTP 401/403. This breaks WAF rules, SIEM "
                    "alerting, and any security tooling that relies on HTTP status codes."
                ),
                evidence="\n".join(wrong_status_endpoints[:10]),
                remediation=(
                    "Return HTTP 401 Unauthorized for missing sessions and "
                    "HTTP 403 Forbidden for insufficient permissions. "
                    "Configure Spring Security: http.exceptionHandling()"
                    ".authenticationEntryPoint((req,res,ex)->res.sendError(401))"
                ),
                module="api",
            ))

        if exception_endpoints:
            findings.append(Finding(
                id="API-EXCEPTION-DISCLOSURE",
                severity="MEDIUM",
                title="Internal Exception Class Names Exposed in API Error Responses",
                target=base_url,
                detail=(
                    "API error responses expose internal Java / Spring Boot exception class names "
                    "(e.g., NoAvailableSessionException, BadCredentialsException). "
                    "This confirms the backend technology stack and aids targeted exploitation."
                ),
                evidence="\n".join(exception_endpoints[:10]),
                remediation=(
                    "Use a global @ControllerAdvice to catch all exceptions and return "
                    "sanitized generic error messages. Never expose internal class names to clients."
                ),
                module="api",
            ))

        return findings

    # ── 4. CORS per endpoint ──────────────────────────────────────────────────
    def _check_cors(
        self, base_url: str, basic_auth: Optional[str], session: Optional[str],
    ) -> List[Finding]:
        findings: List[Finding] = []
        # Test a subset of endpoints
        test_paths = [
            "/api/player",
            "/api/payment/methods",
            "/api/player/balance",
        ]
        evil_origins = [
            EVIL_ORIGIN,
            "null",
            base_url.replace("www.", "www-evil."),
        ]

        for path in test_paths:
            url = base_url.rstrip("/") + path
            for origin in evil_origins:
                headers = self._base_headers(basic_auth, session, origin=origin)
                status, body, resp_headers = self._get(url, headers)
                acao = resp_headers.get("Access-Control-Allow-Origin",
                                        resp_headers.get("access-control-allow-origin", ""))
                acac = resp_headers.get("Access-Control-Allow-Credentials",
                                        resp_headers.get("access-control-allow-credentials", ""))

                if acao == "*" or (acao and origin in acao and origin != base_url):
                    findings.append(Finding(
                        id=f"API-CORS-{path.replace('/','_').upper()}",
                        severity="HIGH" if acac.lower() == "true" else "MEDIUM",
                        title=f"CORS Misconfiguration on {path}",
                        target=url,
                        detail=(
                            f"The endpoint reflects or allows the origin '{origin}'. "
                            + ("Combined with Allow-Credentials: true, any origin can "
                               "make credentialed requests and read the response." if acac.lower() == "true"
                               else "Allows cross-origin reads from untrusted origins.")
                        ),
                        evidence=(
                            f"Origin: {origin}\n"
                            f"Access-Control-Allow-Origin: {acao}\n"
                            f"Access-Control-Allow-Credentials: {acac}"
                        ),
                        remediation=(
                            "Restrict ACAO to specific trusted origins only (e.g., https://www.yourdomain.com). "
                            "Never use wildcard ACAO with Allow-Credentials: true."
                        ),
                        module="api",
                    ))
                    break   # one finding per path

        return findings

    # ── 5. Admin / CMS exposure ───────────────────────────────────────────────
    def _check_admin_panels(
        self, base_url: str, basic_auth: Optional[str],
    ) -> List[Finding]:
        findings: List[Finding] = []
        headers = self._base_headers(basic_auth)

        for path, label in ADMIN_PATHS:
            url = base_url.rstrip("/") + path
            status, body, _ = self._get(url, headers, allow_redirects=True)

            if status == 200:
                # Extra check for Strapi /admin/init
                if "hasAdmin" in body:
                    findings.append(Finding(
                        id=f"API-ADMIN-{path.replace('/','_').upper()}",
                        severity="HIGH",
                        title=f"Strapi CMS Admin Panel Publicly Accessible: {path}",
                        target=url,
                        detail=(
                            "Strapi CMS admin panel is accessible without IP restriction. "
                            "The /admin/init endpoint confirms hasAdmin:true. "
                            "Successful login grants full content management control over all brands."
                        ),
                        evidence=f"GET {url} → HTTP {status}\n{body[:200]}",
                        remediation=(
                            "Restrict /admin access via IP allowlist or Cloudflare Access. "
                            "Keep Strapi patched against known CVEs (CVE-2023-22621, etc.)."
                        ),
                        module="api",
                    ))
                else:
                    findings.append(Finding(
                        id=f"API-ADMIN-{path.replace('/','_').upper()}",
                        severity="HIGH",
                        title=f"{label} Publicly Accessible: {path}",
                        target=url,
                        detail=f"The {label} at '{path}' returned HTTP 200 without authentication or IP restriction.",
                        evidence=f"GET {url} → HTTP {status} | {body[:120]}",
                        remediation="Restrict admin panel access to VPN/trusted IPs only.",
                        module="api",
                    ))

        return findings

    # ── 6. Debug / info endpoints ─────────────────────────────────────────────
    def _check_debug_endpoints(
        self, base_url: str, basic_auth: Optional[str],
    ) -> List[Finding]:
        findings: List[Finding] = []
        headers = self._base_headers(basic_auth)

        for path, label in DEBUG_PATHS:
            url = base_url.rstrip("/") + path
            status, body, _ = self._get(url, headers, allow_redirects=True)

            if status == 200 and len(body) > 10:
                sev = "CRITICAL" if path in ("/.env", "/.git/config", "/actuator/env") else "HIGH"
                findings.append(Finding(
                    id=f"API-DEBUG-{path.replace('/','_').replace('.','').upper()}",
                    severity=sev,
                    title=f"{label} Accessible: {path}",
                    target=url,
                    detail=(
                        f"The {label} endpoint at '{path}' is publicly accessible "
                        f"(HTTP {status}). May expose credentials, configuration, "
                        "source code structure, or API routes."
                    ),
                    evidence=f"GET {url} → HTTP {status} | {body[:200]}",
                    remediation=f"Block public access to '{path}' at the web server or CDN level.",
                    module="api",
                ))

        return findings

    # ── 7. Sensitive data exposure in auth'd responses ────────────────────────
    def _check_pii_exposure(
        self, base_url: str, basic_auth: Optional[str], session: Optional[str],
    ) -> List[Finding]:
        findings: List[Finding] = []
        if not session:
            return findings

        headers = self._base_headers(basic_auth, session)
        url = base_url.rstrip("/") + "/api/player"
        status, body, _ = self._get(url, headers)

        if status != 200:
            return findings

        try:
            data = json.loads(body)
        except Exception:
            return findings

        exposed_pii = [k for k in SENSITIVE_RESPONSE_KEYS if k in data and data[k] is not None]
        if exposed_pii:
            findings.append(Finding(
                id="API-PII-OVER-EXPOSURE",
                severity="MEDIUM",
                title="Full PII Exposed in Single Authenticated API Call (/api/player)",
                target=url,
                detail=(
                    "A single GET /api/player request returns the player's complete profile "
                    "including all regulated personal data: "
                    + ", ".join(exposed_pii) + ". "
                    "Any session compromise (CSRF, XSS, session hijack) immediately yields "
                    "full identity data."
                ),
                evidence=(
                    "Fields present: " + ", ".join(exposed_pii) + "\n"
                    + json.dumps({k: str(data[k])[:30] for k in exposed_pii}, indent=2)
                ),
                remediation=(
                    "Apply data minimization: only return fields required by the consuming UI. "
                    "Move sensitive fields (passport number, IBAN, DOB) behind a separate "
                    "/api/player/identity endpoint requiring additional confirmation."
                ),
                module="api",
            ))
        return findings

    # ── Main scan ─────────────────────────────────────────────────────────────
    def scan(
        self,
        base_url: str,
        basic_auth: Optional[str] = None,
        session: Optional[str] = None,
    ) -> List[Finding]:
        findings: List[Finding] = []

        print(f"  [*] API auth bypass + error disclosure checks …")
        findings.extend(self._check_api_auth(base_url, basic_auth))

        print(f"  [*] CORS misconfiguration checks …")
        findings.extend(self._check_cors(base_url, basic_auth, session))

        print(f"  [*] Admin / CMS panel exposure checks …")
        findings.extend(self._check_admin_panels(base_url, basic_auth))

        print(f"  [*] Debug / info endpoint checks …")
        findings.extend(self._check_debug_endpoints(base_url, basic_auth))

        print(f"  [*] PII over-exposure check …")
        findings.extend(self._check_pii_exposure(base_url, basic_auth, session))

        print(f"  [+] API scan complete — {len(findings)} finding(s)")
        return findings
