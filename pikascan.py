#!/usr/bin/env python3
"""
╔════════════════════════════════════════════════════════════╗
║             pikascan — Web App Security Scanner            ║
║                          author: Ender Phan                ║
║  Modules: subdomains · JS secrets · headers · cookies      ║
║           auth · rate-limit · CSRF · API bypass · CORS     ║
║           frontend · external tools (nuclei, dalfox, …)   ║
╚════════════════════════════════════════════════════════════╝

Usage:
  # Run everything — all built-in modules + all external tools
  python pikascan.py example.com --all

  # Lite scan — all built-in modules only (no external tools)
  python pikascan.py example.com --lite

  # Specific modules only
  python pikascan.py example.com --frontend --headers

  # External tools in addition to built-in modules (authenticated)
  python pikascan.py example.com -u user@example.com -p Password1 --tools

  # Provide existing session for authenticated API checks
  python pikascan.py example.com --session <JSESSIONID_value> --basic-auth user:pass

Mode summary:
  --all   → subdomains + js + headers + auth + api + frontend + tools (everything)
  --lite  → subdomains + js + headers + auth + api + frontend (no external tools)
  (none)  → same as --lite (default)
  --tools → add external tools on top of whatever modules are selected
"""
import argparse
import os
import sys
from datetime import datetime
from urllib.parse import urlparse

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from modules import Finding
from modules.subdomains import SubdomainScanner
from modules.js_analyzer import JSAnalyzer
from modules.headers import HeaderScanner
from modules.auth import AuthScanner
from modules.api import APIScanner
from modules.frontend import FrontendScanner
from modules.tool_runner import ToolRunner
from modules.reporter import Reporter, console


# ─────────────────────────────────────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="pikascan — Web Application Security Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    p.add_argument("target",
                   help="Target domain or URL (e.g., example.com or https://www.example.com)")

    # Preset scan modes
    pm = p.add_argument_group("Scan Modes (quick presets)")
    pm.add_argument("--all",  action="store_true",
                    help="Run EVERYTHING — all built-in modules + all external tools")
    pm.add_argument("--lite", action="store_true",
                    help="Run all built-in modules only, skip external tools (default behaviour)")

    # Individual module toggles
    mg = p.add_argument_group("Individual Modules (combine freely; overrides --lite default)")
    mg.add_argument("--subdomains", action="store_true", help="Subdomain enumeration")
    mg.add_argument("--js",         action="store_true", help="JavaScript file analysis")
    mg.add_argument("--headers",    action="store_true", help="Security headers & cookies")
    mg.add_argument("--auth",       action="store_true", help="Auth & session testing")
    mg.add_argument("--api",        action="store_true", help="API security testing")
    mg.add_argument("--frontend",   action="store_true", help="Frontend / HTML DOM analysis")
    mg.add_argument("--tools",      action="store_true",
                    help="Add external tools (nuclei, dalfox, retire, katana, ffuf, …)")

    # Credentials
    cg = p.add_argument_group("Credentials (for authenticated testing)")
    cg.add_argument("-u", "--username",   help="Account email / username")
    cg.add_argument("-p", "--password",   help="Account password")
    cg.add_argument("--basic-auth",       metavar="USER:PASS",
                    help="HTTP Basic Auth credentials (e.g., user:pass)")
    cg.add_argument("--login-url",        help="Override login endpoint (default: /api/login)")
    cg.add_argument("--session",          metavar="TOKEN",
                    help="Use an existing session token (JSESSIONID value)")

    # Output
    og = p.add_argument_group("Output")
    og.add_argument("-o", "--output",   default="./scan_results",
                    help="Output directory for reports (default: ./scan_results)")
    og.add_argument("--no-report",      action="store_true",
                    help="Skip saving report files")

    return p.parse_args()


# ─────────────────────────────────────────────────────────────────────────────
def normalize_target(raw: str):
    """Return (domain, base_url)."""
    raw = raw.strip().rstrip("/")
    if raw.startswith(("http://", "https://")):
        parsed   = urlparse(raw)
        domain   = parsed.netloc
        base_url = f"{parsed.scheme}://{parsed.netloc}"
    else:
        # Strip leading www. to get root domain for CT log queries, keep www. in base_url
        domain   = raw.lstrip("www.") if raw.startswith("www.") else raw
        base_url = f"https://www.{domain}"
    return domain, base_url


# ─────────────────────────────────────────────────────────────────────────────
def print_banner(target: str, base_url: str, modules: list) -> None:
    console.print()
    console.print(
        "[bold cyan]"
        "╔════════════════════════════════════════════════════════════╗\n"
        "║             pikascan — Web App Security Scanner            ║\n"
        "║                      author: Ender Phan                    ║\n"
        "╚════════════════════════════════════════════════════════════╝"
        "[/bold cyan]"
    )
    console.print(f"  [bold]Target :[/bold] {base_url}  ([dim]{target}[/dim])")
    console.print(f"  [bold]Modules:[/bold] {', '.join(modules)}")
    console.print(f"  [bold]Started:[/bold] {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    console.print()


# ─────────────────────────────────────────────────────────────────────────────
def main() -> None:
    args = parse_args()

    domain, base_url = normalize_target(args.target)

    # ── Resolve which modules to run ─────────────────────────────────────────
    BUILTIN_KEYS = ("subdomains", "js", "headers", "auth", "api", "frontend")

    if args.all:
        # --all → run every built-in module AND external tools
        run = {k: True for k in BUILTIN_KEYS}
        run["tools"] = True

    elif args.lite:
        # --lite → all built-in modules, no external tools
        run = {k: True for k in BUILTIN_KEYS}
        run["tools"] = False

    else:
        # If any individual module flag was set, run only those;
        # otherwise default to all built-in (same as --lite).
        explicit = any([args.subdomains, args.js, args.headers,
                        args.auth, args.api, args.frontend])
        run = {
            "subdomains": args.subdomains or not explicit,
            "js":         args.js         or not explicit,
            "headers":    args.headers    or not explicit,
            "auth":       args.auth       or not explicit,
            "api":        args.api        or not explicit,
            "frontend":   args.frontend   or not explicit,
            "tools":      args.tools,
        }

    active_modules = [k for k, v in run.items() if v]

    print_banner(domain, base_url, active_modules)

    # ── Tool availability banner ──────────────────────────────────────────────
    tool_runner = ToolRunner()
    if run["tools"]:
        reporter_tmp = Reporter()
        reporter_tmp.section("External Tool Availability")
        tool_runner.print_tool_status()
    else:
        console.print(
            "  [dim]Tip: run with [bold]--tools[/bold] to also invoke nuclei, dalfox, "
            "retire, katana, dalfox, wafw00f, …[/dim]\n"
        )

    reporter      = Reporter()
    all_findings: list = []
    scan_data = {
        "target":     domain,
        "base_url":   base_url,
        "scan_date":  datetime.now().isoformat(),
        "subdomains": [],
        "js_files":   [],
    }

    # ── 1. Subdomain enumeration ──────────────────────────────────────────────
    extra_subs: list = []
    if run["subdomains"]:
        reporter.section("Subdomain Enumeration")
        # Optionally gather extra subs from subfinder/amass if --tools
        if run["tools"]:
            sf = tool_runner.run_subfinder(domain)
            am = tool_runner.run_amass(domain)
            extra_subs = list(set(sf + am))
            if extra_subs:
                console.print(f"  [+] {len(extra_subs)} extra subs from subfinder/amass")

        scanner    = SubdomainScanner()
        subdomains = scanner.scan(domain, extra_subs=extra_subs or None)
        scan_data["subdomains"] = subdomains
        sub_findings = scanner.analyze(subdomains)
        all_findings.extend(sub_findings)
        reporter.print_subdomains(subdomains)
        if sub_findings:
            console.print()
            console.print("[bold yellow]Subdomain security findings:[/bold yellow]")
            reporter.print_findings_table(sub_findings)

    # ── 2. JS file analysis ───────────────────────────────────────────────────
    js_dir: str = ""
    if run["js"]:
        reporter.section("JavaScript File Analysis")
        analyzer = JSAnalyzer()
        js_findings, js_files = analyzer.scan(base_url)
        scan_data["js_files"] = js_files
        all_findings.extend(js_findings)
        reporter.print_js_findings(js_findings)

        # Save downloaded JS files so retire can scan them
        js_dir = os.path.join(args.output, "js_cache")

    # ── 3. Security headers & cookies ─────────────────────────────────────────
    if run["headers"]:
        reporter.section("Security Headers & Cookie Attributes")
        header_scanner = HeaderScanner()
        hdr_findings   = header_scanner.scan(base_url)
        all_findings.extend(hdr_findings)
        reporter.print_findings_table(hdr_findings)

    # ── 4. Authentication & session testing ───────────────────────────────────
    if run["auth"]:
        reporter.section("Authentication & Session Testing")
        auth_scanner  = AuthScanner()
        auth_findings = auth_scanner.scan(
            base_url,
            login_url=args.login_url,
            username=args.username,
            password=args.password,
            basic_auth=args.basic_auth,
            session=args.session,
        )
        all_findings.extend(auth_findings)
        reporter.print_findings_table(auth_findings)

    # ── 5. API security ───────────────────────────────────────────────────────
    if run["api"]:
        reporter.section("API Security Testing")
        api_scanner  = APIScanner()
        api_findings = api_scanner.scan(
            base_url,
            basic_auth=args.basic_auth,
            session=args.session,
        )
        all_findings.extend(api_findings)
        reporter.print_findings_table(api_findings)

    # ── 6. Frontend / HTML DOM analysis ──────────────────────────────────────
    if run["frontend"]:
        reporter.section("Frontend / HTML DOM Analysis")
        fe_scanner  = FrontendScanner()
        fe_findings = fe_scanner.scan(base_url)
        all_findings.extend(fe_findings)
        reporter.print_findings_table(fe_findings)

    # ── 7. External tools ─────────────────────────────────────────────────────
    if run["tools"]:
        reporter.section("External Tools Scan")

        # Gather crawled URLs via katana / gau first (feeds nuclei, dalfox, retire)
        crawled_urls: list = []
        katana_urls = tool_runner.run_katana(base_url)
        gau_urls    = tool_runner.run_gau(domain)
        crawled_urls = list(set(katana_urls + gau_urls))
        if crawled_urls:
            console.print(f"  [+] {len(crawled_urls)} unique URLs gathered (katana + gau)")

        tool_findings: list = []

        # WAF detection
        waf_findings = tool_runner.run_wafw00f(base_url)
        tool_findings.extend(waf_findings)

        # TLS / SSL testing (testssl.sh)
        tls_findings = tool_runner.run_testssl(base_url)
        tool_findings.extend(tls_findings)

        # httpx tech detection
        httpx_findings = tool_runner.run_httpx(
            [base_url] + [f"https://{s['hostname']}" for s in scan_data.get("subdomains", [])
                          if s.get("resolves")]
        )
        tool_findings.extend(httpx_findings)

        # Nuclei vulnerability scan
        nuc_findings = tool_runner.run_nuclei(base_url)
        tool_findings.extend(nuc_findings)

        # dalfox XSS scan — feed crawled URLs, fall back to base_url
        dalfox_targets = crawled_urls if crawled_urls else [base_url]
        dalf_findings = tool_runner.run_dalfox(dalfox_targets)
        tool_findings.extend(dalf_findings)

        # Retire.js — only run if we downloaded JS files into js_dir
        if js_dir and os.path.isdir(js_dir):
            ret_findings = tool_runner.run_retire(js_dir)
            tool_findings.extend(ret_findings)

        # TruffleHog — live secret scanning
        th_findings = tool_runner.run_trufflehog(base_url)
        tool_findings.extend(th_findings)

        # FFUF directory brute-force
        ffuf_findings = tool_runner.run_ffuf(base_url)
        tool_findings.extend(ffuf_findings)

        all_findings.extend(tool_findings)
        reporter.print_findings_table(tool_findings)

    # ── Final summary + details ───────────────────────────────────────────────
    reporter.print_summary(all_findings)

    # ── Save reports ──────────────────────────────────────────────────────────
    if not args.no_report:
        reporter.save_reports(all_findings, scan_data, args.output)


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        console.print("\n[bold red]Scan interrupted by user.[/bold red]")
        sys.exit(1)
