"""
External tool integration layer.

Auto-detects which security tools are installed and runs them
with battle-tested flags, then parses their output into Finding objects.

Tier-1 (expected to be present — used in real assessments):
  nuclei, dalfox, retire (retire.js), katana, gau, httpx

Tier-2 (commonly on Kali / pentest boxes):
  subfinder, amass, wafw00f, testssl.sh

Tier-3 (optional extras):
  dnsx, subjack, ffuf, wapiti, xsstrike, trufflehog
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
from typing import Dict, List, Optional, Tuple

import requests
import urllib3

from . import Finding

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ─────────────────────────────────────────────────────────────────────────────
# Tool catalogue
# ─────────────────────────────────────────────────────────────────────────────
TOOLS: Dict[str, Dict] = {
    # Tier-1
    "nuclei":     {"bin": "nuclei",     "tier": 1, "desc": "Vulnerability scanner (templates)"},
    "dalfox":     {"bin": "dalfox",     "tier": 1, "desc": "XSS scanner"},
    "retire":     {"bin": "retire",     "tier": 1, "desc": "Vulnerable JS library detector"},
    "katana":     {"bin": "katana",     "tier": 1, "desc": "Web application crawler"},
    "gau":        {"bin": "gau",        "tier": 1, "desc": "Historical URL collector (Wayback/URLScan)"},
    "httpx":      {"bin": "httpx",      "tier": 1, "desc": "Fast HTTP prober with tech detection"},
    # Tier-2
    "subfinder":  {"bin": "subfinder",  "tier": 2, "desc": "Passive subdomain enumeration"},
    "amass":      {"bin": "amass",      "tier": 2, "desc": "Subdomain enumeration (OSINT)"},
    "wafw00f":    {"bin": "wafw00f",    "tier": 2, "desc": "WAF detection"},
    "testssl":    {"bin": "testssl.sh", "tier": 2, "desc": "TLS/SSL configuration analyzer"},
    # Tier-3
    "dnsx":       {"bin": "dnsx",       "tier": 3, "desc": "DNS toolkit (wildcard, brute force)"},
    "ffuf":       {"bin": "ffuf",       "tier": 3, "desc": "Web fuzzer (directory/endpoint discovery)"},
    "wapiti":     {"bin": "wapiti",     "tier": 3, "desc": "Full web vulnerability scanner"},
    "trufflehog": {"bin": "trufflehog", "tier": 3, "desc": "Secrets scanner (JS/git)"},
}

# Default nuclei template tags to use
NUCLEI_TAGS = "cve,exposure,misconfiguration,default-login,xss,sqli,ssrf,lfi,rce,info"
NUCLEI_SEVERITY = "critical,high,medium"


# ─────────────────────────────────────────────────────────────────────────────
# Severity mapping helpers
# ─────────────────────────────────────────────────────────────────────────────
def _nuclei_sev(sev: str) -> str:
    return {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
            "low": "LOW", "info": "INFO"}.get(sev.lower(), "INFO")


def _retire_sev(sev: str) -> str:
    return {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
            "low": "LOW"}.get(sev.lower(), "MEDIUM")


# ─────────────────────────────────────────────────────────────────────────────
def _run(cmd: List[str], timeout: int = 120,
         stdin_data: Optional[str] = None) -> Tuple[int, str, str]:
    """Run a subprocess, return (returncode, stdout, stderr)."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=stdin_data,
        )
        return result.returncode, result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        return -1, "", "TIMEOUT"
    except FileNotFoundError:
        return -1, "", "NOT_FOUND"
    except Exception as exc:
        return -1, "", str(exc)


# ─────────────────────────────────────────────────────────────────────────────
class ToolRunner:
    def __init__(self, output_dir: str = "/tmp/pikascan_tools", timeout: int = 180):
        self.output_dir = output_dir
        self.timeout = timeout
        os.makedirs(output_dir, exist_ok=True)
        self.available: Dict[str, bool] = self._detect()

    # ── Tool detection ────────────────────────────────────────────────────────
    def _detect(self) -> Dict[str, bool]:
        found = {}
        for name, info in TOOLS.items():
            found[name] = shutil.which(info["bin"]) is not None
        return found

    def print_tool_status(self) -> None:
        from rich.console import Console
        from rich.table import Table
        from rich import box
        con = Console()
        t = Table(box=box.SIMPLE_HEAD, header_style="bold blue")
        t.add_column("Tool", style="cyan")
        t.add_column("Status", width=12)
        t.add_column("Description")
        for name, info in TOOLS.items():
            ok = self.available.get(name, False)
            status_text = "[green]✓ found[/green]" if ok else "[dim]✗ not found[/dim]"
            t.add_row(name, status_text, info["desc"])
        con.print(t)

    # ── nuclei ────────────────────────────────────────────────────────────────
    def run_nuclei(self, url: str) -> List[Finding]:
        if not self.available.get("nuclei"):
            return []
        print("  [nuclei] Running template scan …")
        out_file = os.path.join(self.output_dir, "nuclei.json")
        cmd = [
            "nuclei", "-u", url,
            "-tags", NUCLEI_TAGS,
            "-severity", NUCLEI_SEVERITY,
            "-json", "-o", out_file,
            "-silent", "-timeout", "10",
            "-retries", "1",
            "-rate-limit", "50",
        ]
        rc, stdout, stderr = _run(cmd, timeout=self.timeout)
        findings: List[Finding] = []
        # nuclei outputs JSON lines to both stdout and the -o file
        sources = [stdout]
        if os.path.exists(out_file):
            with open(out_file) as f:
                sources.append(f.read())
        for src in sources:
            for line in src.splitlines():
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    r = json.loads(line)
                    info = r.get("info", {})
                    sev = _nuclei_sev(info.get("severity", "info"))
                    matched = r.get("matched-at", r.get("host", url))
                    template_id = r.get("template-id", "unknown")
                    findings.append(Finding(
                        id=f"NUCLEI-{template_id.upper()[:40]}",
                        severity=sev,
                        title=f"[nuclei] {info.get('name', template_id)}",
                        target=matched,
                        detail=(
                            info.get("description", "No description.") + "\n"
                            + f"Template: {template_id} | Tags: {', '.join(info.get('tags', []))}"
                        ),
                        evidence=(
                            r.get("curl-command", "") + "\n"
                            + str(r.get("extracted-results", ""))
                        ),
                        remediation=(
                            " | ".join(info.get("remediation", "")) if isinstance(info.get("remediation"), list)
                            else info.get("remediation", "See nuclei template for details.")
                        ),
                        module="nuclei",
                    ))
                except Exception:
                    continue
        print(f"  [nuclei] {len(findings)} finding(s)")
        return findings

    # ── dalfox (XSS) ──────────────────────────────────────────────────────────
    def run_dalfox(self, urls: List[str]) -> List[Finding]:
        if not self.available.get("dalfox") or not urls:
            return []
        print(f"  [dalfox] Scanning {len(urls)} URL(s) for XSS …")
        urls_file = os.path.join(self.output_dir, "dalfox_urls.txt")
        out_file  = os.path.join(self.output_dir, "dalfox.json")
        with open(urls_file, "w") as f:
            f.write("\n".join(urls[:300]))   # cap to 300 most interesting URLs
        cmd = [
            "dalfox", "file", urls_file,
            "--deep-domxss",
            "--skip-bav",
            "--output", out_file,
            "--format", "json",
            "--timeout", "10",
            "--delay", "100",
            "--worker", "5",
            "--silence",
        ]
        rc, stdout, stderr = _run(cmd, timeout=self.timeout)
        findings: List[Finding] = []
        # dalfox outputs one JSON object per confirmed XSS
        for src in (stdout, open(out_file).read() if os.path.exists(out_file) else ""):
            for line in src.splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                if line.startswith("[POC]"):
                    # text format fallback
                    findings.append(Finding(
                        id=f"DALFOX-XSS-{len(findings)}",
                        severity="HIGH",
                        title="[dalfox] Reflected / DOM XSS Confirmed",
                        target=line,
                        detail="dalfox confirmed a reflected or DOM-based XSS vector.",
                        evidence=line,
                        remediation="Sanitize all user-controlled input before rendering to the DOM. Implement a strict CSP.",
                        module="dalfox",
                    ))
                elif line.startswith("{"):
                    try:
                        r = json.loads(line)
                        xss_type = r.get("type", "XSS")
                        param    = r.get("param", "?")
                        payload  = r.get("payload", "")
                        vuln_url = r.get("evidence", r.get("url", ""))
                        findings.append(Finding(
                            id=f"DALFOX-{xss_type.upper()}-{len(findings)}",
                            severity="HIGH",
                            title=f"[dalfox] {xss_type} XSS on parameter '{param}'",
                            target=vuln_url,
                            detail=f"dalfox confirmed {xss_type} XSS. Parameter: {param}.",
                            evidence=f"Payload: {payload}\nEvidence: {vuln_url}",
                            remediation=(
                                "Sanitize all input before rendering. "
                                "Use DOMPurify for HTML content. "
                                "Implement Content-Security-Policy."
                            ),
                            module="dalfox",
                        ))
                    except Exception:
                        continue
        print(f"  [dalfox] {len(findings)} XSS finding(s)")
        return findings

    # ── retire.js (vulnerable JS libraries) ───────────────────────────────────
    def run_retire(self, js_dir: str) -> List[Finding]:
        if not self.available.get("retire"):
            return []
        if not os.path.isdir(js_dir):
            return []
        print(f"  [retire.js] Scanning JS files in {js_dir} …")
        out_file = os.path.join(self.output_dir, "retire.json")
        # retire requires .js extension — ensure files are renamed
        for f in os.listdir(js_dir):
            if f.endswith(".txt"):
                src = os.path.join(js_dir, f)
                dst = os.path.join(js_dir, f[:-4] + ".js")
                if not os.path.exists(dst):
                    import shutil as sh
                    sh.copy(src, dst)
        cmd = [
            "retire",
            "--js",
            "--path", js_dir,
            "--outputformat", "json",
            "--outputpath", out_file,
            "--exitwith", "0",
        ]
        rc, stdout, stderr = _run(cmd, timeout=60)
        findings: List[Finding] = []
        src_data = ""
        if os.path.exists(out_file):
            with open(out_file) as f:
                src_data = f.read()
        elif stdout:
            src_data = stdout
        try:
            data = json.loads(src_data) if src_data.strip() else []
            if isinstance(data, dict):
                data = data.get("data", [])
            for entry in data:
                if not isinstance(entry, dict):
                    continue
                results = entry.get("results", [])
                for r in results:
                    component   = r.get("component", "unknown")
                    version     = r.get("version", "?")
                    vulns       = r.get("vulnerabilities", [])
                    for v in vulns:
                        sev      = _retire_sev(v.get("severity", "medium"))
                        info_url = v.get("info", [""])[0] if v.get("info") else ""
                        summary  = v.get("identifiers", {}).get("summary", "Known vulnerability")
                        cve      = v.get("identifiers", {}).get("CVE", [])
                        findings.append(Finding(
                            id=f"RETIRE-{component.upper()}-{version.replace('.', '_')}",
                            severity=sev,
                            title=f"[retire.js] Vulnerable JS Library: {component} {version}",
                            target=entry.get("file", js_dir),
                            detail=(
                                f"Component '{component}' version {version} has a known vulnerability: "
                                f"{summary}. CVE: {', '.join(cve) if cve else 'N/A'}."
                            ),
                            evidence=f"File: {entry.get('file','?')}\nRef: {info_url}",
                            remediation=f"Upgrade {component} to the latest stable version.",
                            module="retire",
                        ))
        except Exception as exc:
            print(f"  [retire.js] Parse error: {exc}")
        print(f"  [retire.js] {len(findings)} vulnerable library finding(s)")
        return findings

    # ── katana (crawler) ──────────────────────────────────────────────────────
    def run_katana(self, url: str, depth: int = 3) -> List[str]:
        """Returns a list of discovered URLs (not Finding objects)."""
        if not self.available.get("katana"):
            return []
        print(f"  [katana] Crawling {url} (depth={depth}) …")
        out_file = os.path.join(self.output_dir, "katana_urls.txt")
        cmd = [
            "katana", "-u", url,
            "-d", str(depth),
            "-jc",              # JS crawling
            "-kf", "all",       # known files
            "-silent",
            "-o", out_file,
            "-timeout", "10",
            "-c", "20",         # concurrency
            "-rate-limit", "50",
        ]
        rc, stdout, stderr = _run(cmd, timeout=self.timeout)
        urls: List[str] = []
        for src in (stdout, open(out_file).read() if os.path.exists(out_file) else ""):
            for line in src.splitlines():
                u = line.strip()
                if u.startswith("http"):
                    urls.append(u)
        urls = list(dict.fromkeys(urls))   # deduplicate
        print(f"  [katana] {len(urls)} URL(s) discovered")
        return urls

    # ── gau (historical URLs) ─────────────────────────────────────────────────
    def run_gau(self, domain: str) -> List[str]:
        if not self.available.get("gau"):
            return []
        print(f"  [gau] Collecting historical URLs for {domain} …")
        out_file = os.path.join(self.output_dir, "gau_urls.txt")
        cmd = [
            "gau", domain,
            "--threads", "5",
            "--timeout", "30",
            "--o", out_file,
        ]
        rc, stdout, stderr = _run(cmd, timeout=120, stdin_data=domain)
        urls: List[str] = []
        # gau may write to stdout or file depending on version
        for src in (stdout, open(out_file).read() if os.path.exists(out_file) else ""):
            for line in src.splitlines():
                u = line.strip()
                if u.startswith("http"):
                    urls.append(u)
        urls = list(dict.fromkeys(urls))
        print(f"  [gau] {len(urls)} historical URL(s)")
        return urls

    # ── httpx (HTTP probe subdomains) ─────────────────────────────────────────
    def run_httpx(self, hosts: List[str]) -> List[Finding]:
        if not self.available.get("httpx") or not hosts:
            return []
        print(f"  [httpx] Probing {len(hosts)} host(s) …")
        hosts_file = os.path.join(self.output_dir, "httpx_hosts.txt")
        out_file   = os.path.join(self.output_dir, "httpx.json")
        with open(hosts_file, "w") as f:
            f.write("\n".join(hosts))
        cmd = [
            "httpx",
            "-l", hosts_file,
            "-title", "-tech-detect", "-status-code",
            "-json", "-o", out_file,
            "-silent",
            "-timeout", "10",
            "-threads", "50",
        ]
        rc, stdout, stderr = _run(cmd, timeout=120)
        findings: List[Finding] = []
        for src in (stdout, open(out_file).read() if os.path.exists(out_file) else ""):
            for line in src.splitlines():
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    r = json.loads(line)
                    tech  = r.get("tech", r.get("technologies", []))
                    title = r.get("title", "")
                    url   = r.get("url", r.get("input", ""))
                    code  = r.get("status_code", r.get("status-code", 0))
                    if tech or (code == 200 and title):
                        findings.append(Finding(
                            id=f"HTTPX-{url.replace('https://','').replace('http://','')[:40]}",
                            severity="INFO",
                            title=f"[httpx] Live Host: {url}  [{code}]  {title[:50]}",
                            target=url,
                            detail=f"Technology stack detected: {', '.join(tech) if tech else 'N/A'}",
                            evidence=f"HTTP {code} | Title: {title} | Tech: {', '.join(tech)}",
                            remediation="Review technology versions for known CVEs.",
                            module="httpx",
                        ))
                except Exception:
                    continue
        print(f"  [httpx] {len(findings)} live host(s) with tech info")
        return findings

    # ── subfinder ────────────────────────────────────────────────────────────
    def run_subfinder(self, domain: str) -> List[str]:
        if not self.available.get("subfinder"):
            return []
        print(f"  [subfinder] Passive subdomain enumeration for {domain} …")
        out_file = os.path.join(self.output_dir, "subfinder.txt")
        cmd = [
            "subfinder", "-d", domain,
            "-silent", "-o", out_file,
            "-timeout", "30",
        ]
        rc, stdout, stderr = _run(cmd, timeout=120)
        subs: List[str] = []
        for src in (stdout, open(out_file).read() if os.path.exists(out_file) else ""):
            for line in src.splitlines():
                s = line.strip().lower()
                if s and domain in s:
                    subs.append(s)
        subs = list(dict.fromkeys(subs))
        print(f"  [subfinder] {len(subs)} subdomain(s) found")
        return subs

    # ── amass (passive only to avoid noise) ───────────────────────────────────
    def run_amass(self, domain: str) -> List[str]:
        if not self.available.get("amass"):
            return []
        print(f"  [amass] Subdomain enumeration for {domain} …")
        out_file = os.path.join(self.output_dir, "amass.txt")
        cmd = [
            "amass", "enum",
            "-passive",
            "-d", domain,
            "-o", out_file,
            "-timeout", "3",    # minutes
        ]
        rc, stdout, stderr = _run(cmd, timeout=200)
        subs: List[str] = []
        for src in (stdout, open(out_file).read() if os.path.exists(out_file) else ""):
            for line in src.splitlines():
                s = line.strip().lower()
                if s and domain in s:
                    subs.append(s)
        return list(dict.fromkeys(subs))

    # ── wafw00f (WAF detection) ───────────────────────────────────────────────
    def run_wafw00f(self, url: str) -> List[Finding]:
        if not self.available.get("wafw00f"):
            return []
        print(f"  [wafw00f] Detecting WAF on {url} …")
        cmd = ["wafw00f", url, "-a"]
        rc, stdout, stderr = _run(cmd, timeout=60)
        findings: List[Finding] = []
        output = stdout + stderr
        # Parse lines like: "The site ... is behind X WAF"
        for line in output.splitlines():
            line = line.strip()
            if "is behind" in line.lower() or "protected by" in line.lower():
                findings.append(Finding(
                    id="WAFW00F-DETECTED",
                    severity="INFO",
                    title=f"[wafw00f] WAF Detected",
                    target=url,
                    detail=line,
                    evidence=output[:500],
                    remediation="Note the WAF vendor for bypass research. Ensure WAF rules cover OWASP Top-10.",
                    module="wafw00f",
                ))
            elif "no waf detected" in line.lower() or "not protected" in line.lower():
                findings.append(Finding(
                    id="WAFW00F-NONE",
                    severity="MEDIUM",
                    title="[wafw00f] No WAF Detected",
                    target=url,
                    detail="No Web Application Firewall was detected in front of the target.",
                    evidence=line,
                    remediation=(
                        "Consider deploying a WAF (Cloudflare, AWS WAF, ModSecurity) "
                        "to add a layer of defence against common attacks."
                    ),
                    module="wafw00f",
                ))
        return findings

    # ── testssl.sh (TLS analysis) ─────────────────────────────────────────────
    def run_testssl(self, url: str) -> List[Finding]:
        if not self.available.get("testssl"):
            return []
        print(f"  [testssl.sh] TLS/SSL analysis on {url} …")
        out_file = os.path.join(self.output_dir, "testssl.json")
        cmd = [
            "testssl.sh",
            "--jsonfile", out_file,
            "--fast",
            "--color", "0",
            "--quiet",
            url,
        ]
        rc, stdout, stderr = _run(cmd, timeout=180)
        findings: List[Finding] = []
        if not os.path.exists(out_file):
            return findings
        try:
            with open(out_file) as f:
                data = json.load(f)
            for entry in data:
                severity_map = {"CRITICAL": "CRITICAL", "HIGH": "HIGH",
                                "MEDIUM": "MEDIUM", "LOW": "LOW",
                                "WARN": "MEDIUM", "INFO": "INFO", "OK": "INFO"}
                sev = severity_map.get(entry.get("severity", "INFO"), "INFO")
                if sev in ("CRITICAL", "HIGH", "MEDIUM"):
                    findings.append(Finding(
                        id=f"TESTSSL-{entry.get('id','?').upper()[:30]}",
                        severity=sev,
                        title=f"[testssl] {entry.get('finding', entry.get('id', 'TLS Issue'))}",
                        target=url,
                        detail=entry.get("finding", ""),
                        evidence=f"Test: {entry.get('id','?')} | CVE: {entry.get('cve','')}",
                        remediation=(
                            "Update TLS configuration: disable weak ciphers, "
                            "enforce TLS 1.2+, enable HSTS, fix certificate issues."
                        ),
                        module="testssl",
                    ))
        except Exception as exc:
            print(f"  [testssl.sh] Parse error: {exc}")
        print(f"  [testssl.sh] {len(findings)} TLS finding(s)")
        return findings

    # ── ffuf (directory/endpoint discovery) ──────────────────────────────────
    def run_ffuf(self, url: str, wordlist: Optional[str] = None) -> List[Finding]:
        if not self.available.get("ffuf"):
            return []
        wl = wordlist or self._find_wordlist()
        if not wl:
            return []
        print(f"  [ffuf] Directory fuzzing on {url} …")
        out_file = os.path.join(self.output_dir, "ffuf.json")
        cmd = [
            "ffuf",
            "-u", url.rstrip("/") + "/FUZZ",
            "-w", wl,
            "-mc", "200,201,204,301,302,403",
            "-ac",          # auto-calibrate
            "-t", "40",
            "-timeout", "10",
            "-o", out_file,
            "-of", "json",
            "-s",           # silent
        ]
        rc, stdout, stderr = _run(cmd, timeout=self.timeout)
        findings: List[Finding] = []
        if os.path.exists(out_file):
            try:
                data = json.load(open(out_file))
                for r in data.get("results", []):
                    status = r.get("status", 0)
                    path   = r.get("input", {}).get("FUZZ", "?")
                    full_url = r.get("url", f"{url}/{path}")
                    sev = "HIGH" if status == 200 else "MEDIUM"
                    findings.append(Finding(
                        id=f"FFUF-{path.replace('/','_').upper()[:30]}",
                        severity=sev,
                        title=f"[ffuf] Endpoint Discovered: /{path}  [{status}]",
                        target=full_url,
                        detail=f"ffuf discovered an accessible endpoint: {full_url} (HTTP {status}).",
                        evidence=f"GET {full_url} → HTTP {status} ({r.get('length',0)} bytes)",
                        remediation="Review this endpoint for authentication, authorization, and information disclosure.",
                        module="ffuf",
                    ))
            except Exception:
                pass
        return findings

    def _find_wordlist(self) -> Optional[str]:
        candidates = [
            "/usr/share/wordlists/dirb/common.txt",
            "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
            "/usr/share/seclists/Discovery/Web-Content/common.txt",
            "/opt/SecLists/Discovery/Web-Content/common.txt",
        ]
        for p in candidates:
            if os.path.exists(p):
                return p
        return None

    # ── trufflehog (secret scanning on crawled JS) ────────────────────────────
    def run_trufflehog(self, url: str) -> List[Finding]:
        if not self.available.get("trufflehog"):
            return []
        print(f"  [trufflehog] Secret scanning {url} …")
        cmd = [
            "trufflehog", "http",
            "--url", url,
            "--json",
            "--no-update",
        ]
        rc, stdout, stderr = _run(cmd, timeout=120)
        findings: List[Finding] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                r = json.loads(line)
                det_type = r.get("DetectorType", r.get("detectorType", "unknown"))
                raw      = r.get("Raw", r.get("raw", ""))[:60]
                src_meta = r.get("SourceMetadata", {}).get("Data", {})
                link     = src_meta.get("Web", {}).get("link", url)
                findings.append(Finding(
                    id=f"TRUFFLEHOG-{det_type.upper()[:30]}-{len(findings)}",
                    severity="HIGH",
                    title=f"[trufflehog] Secret Detected: {det_type}",
                    target=link,
                    detail=f"trufflehog confirmed a live secret of type '{det_type}'.",
                    evidence=f"Partial raw: {raw}…",
                    remediation="Revoke the secret immediately and rotate all related credentials.",
                    module="trufflehog",
                ))
            except Exception:
                continue
        print(f"  [trufflehog] {len(findings)} secret(s) confirmed live")
        return findings

    # ── Master run: all available tools ──────────────────────────────────────
    def run_all(
        self,
        url: str,
        domain: str,
        subdomains: Optional[List[str]] = None,
        js_dir: Optional[str] = None,
        crawled_urls: Optional[List[str]] = None,
    ) -> List[Finding]:
        all_findings: List[Finding] = []

        # Crawl first so other tools can use discovered URLs
        crawled = crawled_urls or []
        if not crawled:
            crawled = self.run_katana(url)
            crawled += self.run_gau(domain)
            crawled = list(dict.fromkeys(crawled))

        # Core scans
        all_findings.extend(self.run_nuclei(url))
        all_findings.extend(self.run_wafw00f(url))
        all_findings.extend(self.run_testssl(url))

        # XSS scan on crawled URLs (filter to those with parameters)
        param_urls = [u for u in crawled if "?" in u][:200]
        all_findings.extend(self.run_dalfox(param_urls))

        # Subdomain tools
        if subdomains:
            all_findings.extend(self.run_httpx(subdomains))

        # JS library scan
        if js_dir:
            all_findings.extend(self.run_retire(js_dir))

        # Secret scanning
        all_findings.extend(self.run_trufflehog(url))

        # Directory fuzzing
        all_findings.extend(self.run_ffuf(url))

        return all_findings
