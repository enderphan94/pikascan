"""
Terminal reporter (rich) + JSON + Markdown file output.
"""
import json
import os
from datetime import datetime
from typing import Dict, List

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import Finding

console = Console()

SEVERITY_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH":     "bold red",
    "MEDIUM":   "bold yellow",
    "LOW":      "bold cyan",
    "INFO":     "dim white",
}

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "INFO":     "⚪",
}


class Reporter:
    # ── Section header ────────────────────────────────────────────────────────
    def section(self, title: str) -> None:
        console.print()
        console.print(Panel(f"[bold cyan]{title}[/bold cyan]", expand=False))

    # ── Subdomain table ───────────────────────────────────────────────────────
    def print_subdomains(self, subdomains: List[Dict]) -> None:
        if not subdomains:
            console.print("  [dim]No alive subdomains found.[/dim]")
            return

        table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold blue")
        table.add_column("Hostname", style="cyan", no_wrap=True)
        table.add_column("Status", justify="center", width=8)
        table.add_column("Title", max_width=50)
        table.add_column("Notes", max_width=40)

        for s in subdomains:
            status = str(s.get("status") or "?")
            style = "green" if status == "200" else "yellow" if status in ("301","302") else "red"
            table.add_row(
                s["hostname"],
                Text(status, style=style),
                s.get("title", "")[:50],
                ", ".join(s.get("notes", [])),
            )

        console.print(table)
        console.print(f"  [bold green]Total alive: {len(subdomains)}[/bold green]")

    # ── JS findings ───────────────────────────────────────────────────────────
    def print_js_findings(self, findings: List[Finding]) -> None:
        if not findings:
            console.print("  [dim]No JS security issues found.[/dim]")
            return
        self.print_findings_table(findings)

    # ── Generic findings table ────────────────────────────────────────────────
    def print_findings_table(self, findings: List[Finding]) -> None:
        if not findings:
            console.print("  [dim]No findings.[/dim]")
            return

        findings_sorted = sorted(findings, key=lambda f: f.severity_rank)

        table = Table(box=box.SIMPLE_HEAVY, show_header=True, header_style="bold blue",
                      show_lines=True)
        table.add_column("Sev", width=10)
        table.add_column("Title", min_width=40)
        table.add_column("Target", min_width=30, max_width=60, no_wrap=False)
        table.add_column("Evidence", max_width=60, no_wrap=False)

        for f in findings_sorted:
            sev_style = SEVERITY_STYLE.get(f.severity, "white")
            table.add_row(
                Text(f.severity, style=sev_style),
                f.title,
                f.target,
                f.evidence[:200] if f.evidence else "",
            )

        console.print(table)

    # ── Detailed findings block (for high/critical) ───────────────────────────
    def print_finding_detail(self, f: Finding) -> None:
        sev_style = SEVERITY_STYLE.get(f.severity, "white")
        console.print(Panel(
            f"[{sev_style}][{f.severity}][/{sev_style}] {f.title}\n\n"
            f"[bold]Target:[/bold] {f.target}\n\n"
            f"[bold]Detail:[/bold]\n{f.detail}\n\n"
            f"[bold]Evidence:[/bold]\n[dim]{f.evidence}[/dim]\n\n"
            f"[bold]Remediation:[/bold]\n[green]{f.remediation}[/green]",
            title=f"Finding: {f.id}",
            border_style=sev_style,
        ))

    # ── Summary ───────────────────────────────────────────────────────────────
    def print_summary(self, findings: List[Finding]) -> None:
        counts: Dict[str, int] = {s: 0 for s in SEVERITY_STYLE}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1

        console.print()
        console.print(Panel(
            "\n".join(
                f"  {SEVERITY_EMOJI[s]} [bold]{s:10}[/bold] {counts.get(s, 0)}"
                for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            ) + f"\n\n  [bold]Total findings: {len(findings)}[/bold]",
            title="[bold]Scan Summary[/bold]",
            border_style="bold white",
        ))

        # Print details for CRITICAL and HIGH
        critical_high = [f for f in findings if f.severity in ("CRITICAL", "HIGH")]
        if critical_high:
            console.print()
            console.print("[bold red]─── Critical & High Details ───[/bold red]")
            for f in sorted(critical_high, key=lambda x: x.severity_rank):
                self.print_finding_detail(f)

    # ── Save JSON report ──────────────────────────────────────────────────────
    def _to_dict(self, f: Finding) -> Dict:
        return {
            "id": f.id,
            "severity": f.severity,
            "title": f.title,
            "target": f.target,
            "detail": f.detail,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "module": f.module,
        }

    def _counts(self, findings: List[Finding]) -> Dict[str, int]:
        c: Dict[str, int] = {}
        for f in findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def _save_json(self, findings: List[Finding], scan_data: Dict, path: str) -> None:
        report = {
            "scan_info": {
                "target":    scan_data.get("target", ""),
                "base_url":  scan_data.get("base_url", ""),
                "scan_date": scan_data.get("scan_date", ""),
                "tool":      "pikascan v1.0",
            },
            "summary": self._counts(findings),
            "subdomains": scan_data.get("subdomains", []),
            "js_files":   scan_data.get("js_files", []),
            "findings":   [self._to_dict(f) for f in
                           sorted(findings, key=lambda x: x.severity_rank)],
        }
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)

    # ── Save Markdown report ──────────────────────────────────────────────────
    def _save_markdown(self, findings: List[Finding], scan_data: Dict, path: str) -> None:
        target  = scan_data.get("target", "unknown")
        date    = scan_data.get("scan_date", "")
        counts  = self._counts(findings)
        sorted_findings = sorted(findings, key=lambda f: f.severity_rank)

        lines = [
            f"# pikascan Security Report — {target}",
            f"**Scan Date:** {date}  ",
            f"**Tool:** pikascan v1.0  ",
            "",
            "---",
            "",
            "## Summary",
            "",
            "| Severity | Count |",
            "|----------|-------|",
        ]
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            lines.append(f"| {sev} | {counts.get(sev, 0)} |")

        lines += ["", f"**Total findings: {len(findings)}**", "", "---", ""]

        # Table of contents
        lines.append("## Findings")
        lines.append("")
        lines.append("| # | Severity | Module | Title |")
        lines.append("|---|----------|--------|-------|")
        for i, f in enumerate(sorted_findings, 1):
            lines.append(f"| {i} | {f.severity} | {f.module} | {f.title} |")

        lines += ["", "---", ""]

        # Detailed findings
        for i, f in enumerate(sorted_findings, 1):
            lines += [
                f"## Finding #{i} — {f.title}",
                f"**Severity:** {f.severity}  ",
                f"**Module:** {f.module}  ",
                f"**ID:** `{f.id}`",
                "",
                "### Target",
                f"`{f.target}`",
                "",
                "### Detail",
                f.detail,
                "",
            ]
            if f.evidence:
                lines += [
                    "### Evidence",
                    "```",
                    f.evidence[:800],
                    "```",
                    "",
                ]
            if f.remediation:
                lines += [
                    "### Remediation",
                    f.remediation,
                    "",
                ]
            lines += ["---", ""]

        # Subdomain appendix
        subs = scan_data.get("subdomains", [])
        if subs:
            lines += ["## Appendix — Alive Subdomains", ""]
            lines.append("| Hostname | Status | Title | Notes |")
            lines.append("|----------|--------|-------|-------|")
            for s in subs:
                lines.append(
                    f"| {s['hostname']} | {s.get('status','?')} "
                    f"| {s.get('title','')[:50]} | {', '.join(s.get('notes',[]))} |"
                )
            lines += ["", "---", ""]

        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))

    # ── Main save ─────────────────────────────────────────────────────────────
    def save_reports(
        self, findings: List[Finding], scan_data: Dict, output_dir: str,
    ) -> None:
        os.makedirs(output_dir, exist_ok=True)
        target  = scan_data.get("target", "scan").replace(".", "_")
        ts      = datetime.now().strftime("%Y%m%d_%H%M%S")
        base    = os.path.join(output_dir, f"{target}_{ts}")

        json_path = base + ".json"
        md_path   = base + ".md"

        self._save_json(findings, scan_data, json_path)
        self._save_markdown(findings, scan_data, md_path)

        console.print()
        console.print(f"[bold green]✓ JSON report:[/bold green] {json_path}")
        console.print(f"[bold green]✓ Markdown report:[/bold green] {md_path}")
