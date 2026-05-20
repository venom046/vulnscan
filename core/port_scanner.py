"""
core/port_scanner.py — Multi-threaded TCP port scanner with service detection
"""

import socket
import concurrent.futures
from core.utils import Colors, parse_port_range

# Common service name map
SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPC", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 514: "Syslog",
    587: "SMTP/TLS", 631: "IPP", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 2181: "ZooKeeper",
    3000: "HTTP-alt", 3306: "MySQL", 3389: "RDP", 4000: "HTTP-alt",
    5000: "HTTP-alt", 5432: "PostgreSQL", 5672: "AMQP", 5900: "VNC",
    5984: "CouchDB", 6379: "Redis", 6443: "K8s API", 7001: "WebLogic",
    8000: "HTTP-alt", 8080: "HTTP-proxy", 8443: "HTTPS-alt", 8888: "HTTP-alt",
    9000: "PHP-FPM", 9200: "Elasticsearch", 9300: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB",
}

RISKY_SERVICES = {
    21: ("HIGH", "FTP — plain-text credentials, often anonymous login"),
    23: ("CRITICAL", "Telnet — completely unencrypted, replace with SSH"),
    139: ("HIGH", "NetBIOS — Windows network info leakage / EternalBlue risk"),
    445: ("HIGH", "SMB — EternalBlue/WannaCry attack surface"),
    1433: ("HIGH", "MSSQL exposed — potential unauthenticated access"),
    3306: ("HIGH", "MySQL exposed publicly — credential brute-force risk"),
    3389: ("HIGH", "RDP exposed — BlueKeep / brute-force risk"),
    5432: ("MEDIUM", "PostgreSQL exposed publicly"),
    5900: ("HIGH", "VNC exposed — plain-text or weak auth"),
    6379: ("CRITICAL", "Redis open — often unauthenticated, RCE possible"),
    9200: ("CRITICAL", "Elasticsearch open — unauthenticated data access"),
    27017: ("CRITICAL", "MongoDB open — often unauthenticated"),
    11211: ("HIGH", "Memcached exposed — amplification DDoS / data leak"),
}


class PortScanner:
    def __init__(self, target, port_range, threads, timeout, colors: Colors, verbose=False):
        self.target = target
        self.ports = parse_port_range(port_range)
        self.threads = threads
        self.timeout = timeout
        self.c = colors
        self.verbose = verbose
        self.open_ports = []

    def _check_port(self, port):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                result = s.connect_ex((self.target, port))
                if result == 0:
                    return port
        except (socket.error, OSError):
            pass
        return None

    def _grab_banner(self, port):
        """Try to grab service banner."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2)
                s.connect((self.target, port))
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(256).decode("utf-8", errors="ignore").strip()
                return banner[:80] if banner else ""
        except Exception:
            return ""

    def scan(self):
        c = self.c
        total = len(self.ports)
        print(f"  {c.DIM}Scanning {total} ports on {self.target} ({self.threads} threads)...{c.RESET}")

        findings = []
        open_ports = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            results = list(executor.map(self._check_port, self.ports))

        for port in results:
            if port is not None:
                open_ports.append(port)

        open_ports.sort()
        self.open_ports = open_ports

        if not open_ports:
            print(f"  {c.DIM}No open ports found.{c.RESET}")
        else:
            print(f"  {c.GREEN}Found {len(open_ports)} open port(s):{c.RESET}\n")
            print(f"  {'PORT':<8} {'SERVICE':<16} {'STATUS':<10} RISK")
            print(f"  {c.DIM}{'─'*56}{c.RESET}")
            for port in open_ports:
                service = SERVICE_MAP.get(port, "unknown")
                if port in RISKY_SERVICES:
                    sev, desc = RISKY_SERVICES[port]
                    sev_color = c.RED if sev in ("CRITICAL","HIGH") else c.YELLOW
                    print(f"  {c.GREEN}{port:<8}{c.RESET} {service:<16} OPEN       {sev_color}[{sev}]{c.RESET}")
                    if self.verbose:
                        print(f"  {c.DIM}  └─ {desc}{c.RESET}")
                    findings.append({
                        "module": "ports",
                        "severity": sev,
                        "port": port,
                        "service": service,
                        "title": f"Risky service exposed: {service} (port {port})",
                        "description": desc
                    })
                else:
                    print(f"  {c.GREEN}{port:<8}{c.RESET} {service:<16} OPEN       {c.DIM}[INFO]{c.RESET}")

        return {
            "open_ports": open_ports,
            "total_scanned": total,
            "findings": findings
        }
