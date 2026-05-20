"""
core/reporter.py — Print summary table and export reports (JSON / TXT)
"""

import json
from datetime import datetime
from core.utils import Colors, severity_color

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


class Reporter:
    def __init__(self, results: dict, findings: list, colors: Colors):
        self.results = results
        self.findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity","INFO"), 4))
        self.c = colors

    def _counts(self):
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            sev = f.get("severity", "INFO").upper()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def print_summary(self):
        c = self.c
        counts = self._counts()
        total = len(self.findings)

        print(f"\n{c.BOLD}{c.WHITE}  SCAN SUMMARY — {self.results.get('target')}{c.RESET}")
        print(f"  {c.DIM}{'─'*56}{c.RESET}")

        if not self.findings:
            print(f"  {c.GREEN}  No vulnerabilities found.{c.RESET}")
            return

        # Severity breakdown bar
        bar_parts = []
        colors_map = {
            "CRITICAL": c.RED + c.BOLD,
            "HIGH": c.RED,
            "MEDIUM": c.YELLOW,
            "LOW": c.CYAN,
            "INFO": c.DIM
        }
        for sev, n in counts.items():
            if n > 0:
                print(f"  {colors_map[sev]}  {sev:<10} {n:>3} finding(s){c.RESET}")

        print(f"\n  {c.DIM}Total: {total} finding(s){c.RESET}")
        print(f"\n{c.BOLD}  FINDINGS{c.RESET}")
        print(f"  {c.DIM}{'─'*56}{c.RESET}")

        for i, f in enumerate(self.findings, 1):
            sev = f.get("severity", "INFO")
            sc = severity_color(sev, c)
            title = f.get("title", "")
            module = f.get("module", "").upper()
            print(f"\n  {c.DIM}{i:>2}.{c.RESET} {sc}[{sev}]{c.RESET} {c.WHITE}{title}{c.RESET}")
            print(f"       {c.DIM}Module: {module}{c.RESET}")
            desc = f.get("description", "")
            if desc:
                print(f"       {c.DIM}{desc[:100]}{'...' if len(desc) > 100 else ''}{c.RESET}")
            rec = f.get("recommendation", "")
            if rec:
                print(f"       {c.CYAN}↳ {rec[:100]}{c.RESET}")

    def save(self, output_path: str):
        report = {
            "generated": datetime.now().isoformat(),
            "target": self.results.get("target"),
            "ip": self.results.get("ip"),
            "summary": self._counts(),
            "total_findings": len(self.findings),
            "findings": self.findings,
            "modules": self.results.get("modules", {})
        }

        if output_path.endswith(".json"):
            with open(output_path, "w") as f:
                json.dump(report, f, indent=2, default=str)

        else:
            # Plain text report
            c_plain = Colors(disabled=True)
            lines = []
            lines.append("=" * 60)
            lines.append("VULNSCAN REPORT")
            lines.append("=" * 60)
            lines.append(f"Target   : {report['target']}")
            lines.append(f"IP       : {report['ip']}")
            lines.append(f"Generated: {report['generated']}")
            lines.append(f"Total    : {report['total_findings']} finding(s)")
            lines.append("")
            counts = report["summary"]
            for sev, n in counts.items():
                if n:
                    lines.append(f"  {sev:<10}: {n}")
            lines.append("")
            lines.append("FINDINGS")
            lines.append("-" * 60)
            for i, f in enumerate(self.findings, 1):
                lines.append(f"\n{i}. [{f.get('severity')}] {f.get('title')}")
                lines.append(f"   Module: {f.get('module','').upper()}")
                if f.get("description"):
                    lines.append(f"   {f['description']}")
                if f.get("recommendation"):
                    lines.append(f"   Recommendation: {f['recommendation']}")
            lines.append("\n" + "=" * 60)

            with open(output_path, "w") as f:
                f.write("\n".join(lines))
