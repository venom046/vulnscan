#!/usr/bin/env python3
"""
VulnScan - Automatic Vulnerability Scanner for Kali Linux
Author: Security Research Tool
Usage: python3 vulnscan.py <target>
"""

import sys
import os
import argparse
import json
import time
from datetime import datetime
from core.banner import print_banner
from core.port_scanner import PortScanner
from core.header_scanner import HeaderScanner
from core.ssl_scanner import SSLScanner
from core.credential_scanner import CredentialScanner
from core.web_scanner import WebScanner
from core.reporter import Reporter
from core.utils import Colors, validate_target, resolve_target

def parse_args():
    parser = argparse.ArgumentParser(
        description="VulnScan - Automatic Vulnerability Scanner",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("target", help="Target IP or domain (e.g. 192.168.1.1 or example.com)")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Port range to scan (default: 1-1024)\nExamples: 80,443  |  1-65535  |  22,80,443,8080")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Number of threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="Connection timeout in seconds (default: 2.0)")
    parser.add_argument("--skip-ports",    action="store_true", help="Skip port scanning")
    parser.add_argument("--skip-headers",  action="store_true", help="Skip HTTP header analysis")
    parser.add_argument("--skip-ssl",      action="store_true", help="Skip SSL/TLS analysis")
    parser.add_argument("--skip-creds",    action="store_true", help="Skip default credential check")
    parser.add_argument("--skip-web",      action="store_true", help="Skip web vulnerability scan")
    parser.add_argument("-o", "--output",  default=None,
                        help="Save report to file (JSON or TXT based on extension)")
    parser.add_argument("--no-color",      action="store_true", help="Disable colored output")
    parser.add_argument("-v", "--verbose",  action="store_true", help="Verbose output")
    return parser.parse_args()


def run_scan(args):
    c = Colors(disabled=args.no_color)
    print_banner(c)

    # Validate & resolve target
    target_ip = validate_target(args.target)
    if not target_ip:
        print(f"{c.RED}[!] Invalid target: {args.target}{c.RESET}")
        sys.exit(1)

    hostname = args.target
    print(f"\n{c.CYAN}[*] Target   : {c.WHITE}{hostname}{c.RESET}")
    print(f"{c.CYAN}[*] IP       : {c.WHITE}{target_ip}{c.RESET}")
    print(f"{c.CYAN}[*] Started  : {c.WHITE}{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{c.RESET}")
    print(f"{c.CYAN}[*] Threads  : {c.WHITE}{args.threads}{c.RESET}")
    print(f"{c.CYAN}[*] Timeout  : {c.WHITE}{args.timeout}s{c.RESET}")
    print(f"{c.DIM}{'─'*60}{c.RESET}\n")

    results = {
        "target": hostname,
        "ip": target_ip,
        "scan_time": datetime.now().isoformat(),
        "modules": {}
    }
    all_findings = []

    # ── 1. PORT SCANNER ──────────────────────────────────────────
    if not args.skip_ports:
        print(f"{c.YELLOW}[►] MODULE 1/5 — Port Scanner{c.RESET}")
        ps = PortScanner(target_ip, args.ports, args.threads, args.timeout, c, args.verbose)
        port_results = ps.scan()
        results["modules"]["ports"] = port_results
        all_findings.extend(port_results.get("findings", []))
        print()

    # ── 2. HEADER SCANNER ────────────────────────────────────────
    if not args.skip_headers:
        print(f"{c.YELLOW}[►] MODULE 2/5 — HTTP Header Analysis{c.RESET}")
        # Use discovered open ports that are web-related, fallback to 80/443
        web_ports = []
        if not args.skip_ports:
            open_ports = results["modules"]["ports"].get("open_ports", [])
            web_ports = [p for p in open_ports if p in [80, 443, 8080, 8443, 8000, 8888, 3000, 5000]]
        if not web_ports:
            web_ports = [80, 443]
        hs = HeaderScanner(hostname, web_ports, args.timeout, c, args.verbose)
        header_results = hs.scan()
        results["modules"]["headers"] = header_results
        all_findings.extend(header_results.get("findings", []))
        print()

    # ── 3. SSL SCANNER ───────────────────────────────────────────
    if not args.skip_ssl:
        print(f"{c.YELLOW}[►] MODULE 3/5 — SSL/TLS Analysis{c.RESET}")
        ssl_ports = []
        if not args.skip_ports:
            open_ports = results["modules"]["ports"].get("open_ports", [])
            ssl_ports = [p for p in open_ports if p in [443, 8443, 465, 993, 995, 636]]
        if not ssl_ports:
            ssl_ports = [443]
        ss = SSLScanner(hostname, ssl_ports, c, args.verbose)
        ssl_results = ss.scan()
        results["modules"]["ssl"] = ssl_results
        all_findings.extend(ssl_results.get("findings", []))
        print()

    # ── 4. DEFAULT CREDENTIALS ───────────────────────────────────
    if not args.skip_creds:
        print(f"{c.YELLOW}[►] MODULE 4/5 — Default Credential Check{c.RESET}")
        open_ports = []
        if not args.skip_ports:
            open_ports = results["modules"]["ports"].get("open_ports", [])
        cs = CredentialScanner(hostname, target_ip, open_ports, args.timeout, c, args.verbose)
        cred_results = cs.scan()
        results["modules"]["credentials"] = cred_results
        all_findings.extend(cred_results.get("findings", []))
        print()

    # ── 5. WEB VULNERABILITIES ───────────────────────────────────
    if not args.skip_web:
        print(f"{c.YELLOW}[►] MODULE 5/5 — Web Vulnerability Scan{c.RESET}")
        web_ports = []
        if not args.skip_ports:
            open_ports = results["modules"]["ports"].get("open_ports", [])
            web_ports = [p for p in open_ports if p in [80, 443, 8080, 8443, 8000, 8888, 3000, 5000]]
        if not web_ports:
            web_ports = [80, 443]
        ws = WebScanner(hostname, web_ports, args.timeout, c, args.verbose)
        web_results = ws.scan()
        results["modules"]["web"] = web_results
        all_findings.extend(web_results.get("findings", []))
        print()

    # ── REPORT ───────────────────────────────────────────────────
    print(f"{c.DIM}{'─'*60}{c.RESET}")
    reporter = Reporter(results, all_findings, c)
    reporter.print_summary()

    if args.output:
        reporter.save(args.output)
        print(f"\n{c.GREEN}[✔] Report saved to: {args.output}{c.RESET}")

    print(f"\n{c.DIM}Scan completed at {datetime.now().strftime('%H:%M:%S')}{c.RESET}\n")


if __name__ == "__main__":
    try:
        args = parse_args()
        run_scan(args)
    except KeyboardInterrupt:
        print("\n\n[!] Scan interrupted by user.")
        sys.exit(0)
