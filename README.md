# pikascan — Web Application Security Scanner

```
╔════════════════════════════════════════════════════════════╗
║             pikascan — Web App Security Scanner            ║
║                      author: Ender Phan                    ║
╚════════════════════════════════════════════════════════════╝
```

A modular, general-purpose web application security scanner built for penetration testers and bug bounty hunters. pikascan combines hand-written Python detection modules with industry-standard external tools (nuclei, dalfox, retire.js, katana, nikto, nmap, and more) to give you deep coverage across the full attack surface of any web target.

---

## Purpose

pikascan was designed to automate the reconnaissance and vulnerability discovery phase of a web application penetration test. It covers:

- Subdomain enumeration and takeover detection
- JavaScript file analysis (secrets, XSS sinks, DOM vulnerabilities)
- Security header and cookie attribute auditing
- Authentication and session security testing
- API security and authorization bypass testing
- Frontend/HTML DOM vulnerability analysis
- Integration with 16+ external security tools for advanced scanning

The tool generates structured JSON and Markdown reports suitable for manual review or AI-assisted analysis.

---

## Built-in Modules

| Module | What it checks |
|---|---|
| **subdomains** | CT log enumeration (crt.sh), DNS brute-force (80-word list), CNAME dangling DNS, subdomain takeover fingerprints (30+ services: GitHub Pages, S3, Heroku, Netlify, Azure, GCS, …) |
| **js** | Downloads and analyses all JavaScript files — 40+ patterns covering API keys, JWT secrets, cloud credentials (AWS, Stripe, Twilio, SendGrid, Slack, Firebase, Sentry, …), DOM XSS sinks (innerHTML, eval, postMessage, prototype pollution, JSONP), and config leaks |
| **headers** | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP; CORS wildcard+credentials, X-Powered-By/Server disclosure; cookie Secure/HttpOnly/SameSite flags |
| **auth** | Account enumeration (timing/message differences), rate-limit absence, session token strength, CSRF token presence, email-change dual-confirmation check, hidden login endpoint discovery |
| **api** | Unauthenticated access to 19+ protected paths, CORS origin bypass (evil.com / null / subdomain), admin panel exposure (Strapi, Kibana, Grafana, …), debug endpoint leakage (.env, .git, actuator, Swagger, GraphQL, phpinfo), exception class disclosure |
| **frontend** | SRI on cross-origin scripts/styles, reverse tabnapping (`target=_blank` without `rel=noopener`), iframe sandbox, CSRF-less forms, HTTP form actions, mixed content, inline event handlers, verbose HTML comments, base-tag injection risk, autocomplete on sensitive inputs, template injection markers, clickjacking, CSP quality |

---

## External Tools (opt-in with `--tools` or `--all`)

pikascan auto-detects which tools are installed and silently skips any that are missing.

### Tier 1 — Core
| Tool | Purpose |
|---|---|
| [nuclei](https://github.com/projectdiscovery/nuclei) | Template-based vulnerability scanner (CVEs, misconfigs, default creds, XSS, SQLi, SSRF, LFI, RCE) |
| [dalfox](https://github.com/hahwul/dalfox) | Deep DOM-XSS and reflected XSS scanner |
| [retire.js](https://github.com/retirejs/retire.js) | Detects vulnerable JavaScript libraries with known CVEs |
| [katana](https://github.com/projectdiscovery/katana) | Fast JS-aware web crawler — feeds URL lists to dalfox/nuclei |
| [gau](https://github.com/lc/gau) | Historical URL collection from Wayback Machine and URLScan |
| [httpx](https://github.com/projectdiscovery/httpx) | Fast HTTP prober with technology fingerprinting |
| [subfinder](https://github.com/projectdiscovery/subfinder) | Passive subdomain enumeration |

### Tier 2 — Recon & Infrastructure
| Tool | Purpose |
|---|---|
| [amass](https://github.com/owasp-amass/amass) | OSINT-based subdomain enumeration |
| [wafw00f](https://github.com/EnableSecurity/wafw00f) | WAF detection and fingerprinting |
| [nikto](https://github.com/sullo/nikto) | Web server misconfiguration scanner |
| [whatweb](https://github.com/urbanadventurer/WhatWeb) | Technology fingerprinter (CMS, frameworks, versions) |
| [nmap](https://nmap.org/) | Port and service scanner — flags exposed DB/cache ports |
| [testssl.sh](https://github.com/drwetter/testssl.sh) | TLS/SSL configuration and cipher analysis |

### Tier 3 — Optional Extras
| Tool | Purpose |
|---|---|
| [dnsx](https://github.com/projectdiscovery/dnsx) | DNS toolkit for wildcard detection and brute-force |
| [subjack](https://github.com/haccer/subjack) | Subdomain takeover confirmation |
| [ffuf](https://github.com/ffuf/ffuf) | Directory and endpoint discovery (uses SecLists wordlists) |
| [trufflehog](https://github.com/trufflesecurity/trufflehog) | Live secret detection in JS and Git history |
| [wapiti](https://github.com/wapiti-scanner/wapiti) | Full-featured web vulnerability scanner |

---

## Installation

### Quick install (recommended)

```bash
git clone https://github.com/enderphan/pikascan.git
cd pikascan
bash install.sh
```

`install.sh` will:
1. Detect your OS (macOS / Kali Linux / Debian)
2. Create a Python **virtual environment** (`venv/`) — avoids system pip conflicts
3. Install Python requirements into the venv
4. Install Go runtime (if missing)
5. Install Node.js / npm (if missing)
6. Install all 16 external tools via `go install`, `brew`, `apt`, or `npm`
7. Download SecLists wordlists for ffuf
8. Update nuclei templates
9. Generate a `run.sh` wrapper that auto-activates the venv

### Manual install (Python only)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Requirements

- Python 3.9+
- Go 1.20+ (for Go-based tools)
- Node.js + npm (for retire.js)
- macOS with Homebrew **or** Debian/Kali Linux

---

## Usage

### Using the wrapper (after `install.sh`)

```bash
# Run everything
bash run.sh example.com --all

# Lite scan (built-in modules only)
bash run.sh example.com --lite

# Specific modules
bash run.sh example.com --frontend --headers

# Authenticated scan with all tools
bash run.sh example.com -u user@example.com -p Password1 --all
```

### Activating the venv manually

```bash
source venv/bin/activate
python pikascan.py example.com --all
```

### Scan modes

| Flag | Description |
|---|---|
| `--all` | Run **everything** — all built-in modules + all external tools |
| `--lite` | Run all built-in modules only, no external tools (default) |
| *(none)* | Same as `--lite` |
| `--tools` | Add external tools on top of selected built-in modules |

### Individual module flags

Combine any of these to run only specific checks:

```bash
python pikascan.py example.com --subdomains --js
python pikascan.py example.com --headers --frontend
python pikascan.py example.com --auth --api
```

### Credentials & session options

```bash
# Login credentials (enables rate-limit, enumeration, and session checks)
python pikascan.py example.com -u user@example.com -p Password123

# Existing session token
python pikascan.py example.com --session <token_value>

# HTTP Basic Auth
python pikascan.py example.com --basic-auth admin:password

# Custom login endpoint
python pikascan.py example.com -u user -p pass --login-url /auth/login
```

### Output

```bash
# Save reports to a custom directory
python pikascan.py example.com --all -o ./reports/example_com

# Skip saving files (terminal output only)
python pikascan.py example.com --lite --no-report
```

Reports are saved as:
- `scan_results/report_<timestamp>.json` — structured JSON for AI analysis or automation
- `scan_results/report_<timestamp>.md` — human-readable Markdown with table of contents

---

## Project Structure

```
pikascan/
├── pikascan.py              # Main entry point / CLI
├── run.sh                   # Venv wrapper (generated by install.sh)
├── install.sh               # Full installer for all tools
├── requirements.txt         # Python dependencies
├── modules/
│   ├── __init__.py          # Finding dataclass (shared by all modules)
│   ├── subdomains.py        # Subdomain enumeration + takeover detection
│   ├── js_analyzer.py       # JavaScript secret and DOM sink analysis
│   ├── headers.py           # Security headers and cookie auditing
│   ├── auth.py              # Auth, session, and rate-limit testing
│   ├── api.py               # API authorization bypass and CORS testing
│   ├── frontend.py          # HTML/DOM frontend vulnerability checks
│   ├── tool_runner.py       # External tool integration (16 tools)
│   └── reporter.py          # Terminal output + JSON/Markdown reports
└── scan_results/            # Generated reports (created at runtime)
```

---

## Output Example

```
╔════════════════════════════════════════════════════════════╗
║             pikascan — Web App Security Scanner            ║
║                      author: Ender Phan                    ║
╚════════════════════════════════════════════════════════════╝
  Target : https://www.example.com  (example.com)
  Modules: subdomains, js, headers, auth, api, frontend, tools
  Started: 2025-08-10 14:32:01

══ Subdomain Enumeration ══
  [+] Found 23 subdomains via crt.sh
  [+] 18 resolved and responding

══ Security Findings Summary ══
  CRITICAL  2
  HIGH      7
  MEDIUM   11
  LOW       4
  INFO      9
```

Findings are colour-coded in the terminal (red → critical, orange → high, yellow → medium) and full details including POC evidence and remediation are printed for CRITICAL and HIGH severity issues.

---

## Finding Severity Levels

| Severity | Meaning |
|---|---|
| **CRITICAL** | Immediate exploitation risk — exposed secrets, subdomain takeover to S3/Azure, unauthenticated admin access |
| **HIGH** | Significant security impact — XSS, missing HSTS on login, wildcard CORS, prototype pollution sinks |
| **MEDIUM** | Exploitable under certain conditions — missing CSP, SameSite=None cookies, open debug endpoints |
| **LOW** | Defence-in-depth improvements — verbose headers, missing Referrer-Policy |
| **INFO** | Informational / technology fingerprinting — no direct impact |

---

## Disclaimer

> pikascan is intended for **authorized security testing only**.
> Only scan systems you own or have explicit written permission to test.
> The author is not responsible for misuse or any damage caused by this tool.

---

## License

MIT License

Copyright (c) 2025 Ender Phan

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
