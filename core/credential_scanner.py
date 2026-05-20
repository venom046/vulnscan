"""
core/credential_scanner.py — Default credential checks across common services
"""

import socket
import ftplib
import urllib.request
import urllib.error
import ssl
import base64
from core.utils import Colors

# Format: (username, password)
DEFAULT_CREDS = [
    ("admin", "admin"), ("admin", "password"), ("admin", "1234"),
    ("admin", "12345"), ("admin", "123456"), ("admin", ""),
    ("root", "root"), ("root", "toor"), ("root", "password"), ("root", ""),
    ("user", "user"), ("user", "password"), ("guest", "guest"),
    ("test", "test"), ("administrator", "administrator"),
    ("administrator", "password"), ("admin", "admin123"),
    ("pi", "raspberry"), ("ubnt", "ubnt"), ("cisco", "cisco"),
    ("admin", "cisco"), ("admin", "default"), ("service", "service"),
    ("support", "support"), ("operator", "operator"),
]

HTTP_PATHS = [
    "/admin", "/admin/", "/login", "/admin/login", "/manager/html",
    "/phpmyadmin", "/wp-admin", "/wp-login.php", "/administrator",
    "/_admin", "/admin.php", "/admin/index.php",
]


class CredentialScanner:
    def __init__(self, host, ip, open_ports, timeout, colors: Colors, verbose=False):
        self.host = host
        self.ip = ip
        self.open_ports = open_ports
        self.timeout = timeout
        self.c = colors
        self.verbose = verbose

    def _try_ftp(self, port=21):
        """Try anonymous + common FTP credentials."""
        findings = []
        try_creds = [("anonymous", "anonymous@"), ("anonymous", ""), ("ftp", "ftp")] + DEFAULT_CREDS[:10]
        for user, passwd in try_creds:
            try:
                ftp = ftplib.FTP()
                ftp.connect(self.ip, port, timeout=self.timeout)
                ftp.login(user, passwd)
                ftp.quit()
                findings.append({
                    "module": "credentials",
                    "severity": "CRITICAL",
                    "port": port,
                    "service": "FTP",
                    "title": f"Default FTP credentials work: {user}:{passwd} (port {port})",
                    "description": f"FTP login succeeded with credentials {user}:{passwd}",
                    "recommendation": "Disable anonymous FTP access. Set strong, unique passwords."
                })
                break
            except Exception:
                pass
        return findings

    def _try_http_basic(self, port):
        """Try HTTP Basic Auth on common admin paths."""
        scheme = "https" if port in [443, 8443] else "http"
        findings = []
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        for path in HTTP_PATHS[:6]:
            base_url = f"{scheme}://{self.host}:{port}{path}"
            # First check if path requires auth (401)
            try:
                req = urllib.request.Request(base_url, headers={"User-Agent": "Mozilla/5.0"})
                urllib.request.urlopen(req, timeout=self.timeout, context=ctx)
            except urllib.error.HTTPError as e:
                if e.code != 401:
                    continue
            except Exception:
                continue

            # Try default creds
            for user, passwd in DEFAULT_CREDS[:15]:
                cred = base64.b64encode(f"{user}:{passwd}".encode()).decode()
                req = urllib.request.Request(
                    base_url,
                    headers={
                        "Authorization": f"Basic {cred}",
                        "User-Agent": "Mozilla/5.0"
                    }
                )
                try:
                    with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                        if resp.status in (200, 302):
                            findings.append({
                                "module": "credentials",
                                "severity": "CRITICAL",
                                "port": port,
                                "service": "HTTP Basic Auth",
                                "url": base_url,
                                "title": f"Default HTTP Basic Auth: {user}:{passwd} at {path}",
                                "description": f"Login to {base_url} succeeded with {user}:{passwd}",
                                "recommendation": "Immediately change default credentials."
                            })
                            return findings
                except Exception:
                    pass
        return findings

    def _check_redis(self, port=6379):
        """Check for unauthenticated Redis."""
        findings = []
        try:
            with socket.create_connection((self.ip, port), timeout=self.timeout) as s:
                s.sendall(b"PING\r\n")
                resp = s.recv(64).decode("utf-8", errors="ignore")
                if "+PONG" in resp:
                    findings.append({
                        "module": "credentials",
                        "severity": "CRITICAL",
                        "port": port,
                        "service": "Redis",
                        "title": f"Redis unauthenticated access (port {port})",
                        "description": "Redis responded to PING without authentication.",
                        "recommendation": "Enable requirepass in redis.conf. Bind to localhost only."
                    })
        except Exception:
            pass
        return findings

    def _check_mongodb(self, port=27017):
        """Check MongoDB for unauthenticated access."""
        findings = []
        # MongoDB handshake: send ismaster command
        ismaster = b"\x41\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00" \
                   b"\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff" \
                   b"\x13\x00\x00\x00\x10ismaster\x00\x01\x00\x00\x00\x00"
        try:
            with socket.create_connection((self.ip, port), timeout=self.timeout) as s:
                s.sendall(ismaster)
                resp = s.recv(128)
                if resp and len(resp) > 10:
                    findings.append({
                        "module": "credentials",
                        "severity": "CRITICAL",
                        "port": port,
                        "service": "MongoDB",
                        "title": f"MongoDB accessible without credentials (port {port})",
                        "description": "MongoDB responded to an ismaster query without authentication.",
                        "recommendation": "Enable MongoDB auth (security.authorization: enabled in mongod.conf)."
                    })
        except Exception:
            pass
        return findings

    def _check_elasticsearch(self, port=9200):
        """Check Elasticsearch for open access."""
        findings = []
        scheme = "https" if port == 9243 else "http"
        url = f"{scheme}://{self.host}:{port}/"
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                data = resp.read(512).decode("utf-8", errors="ignore")
                if "cluster_name" in data or "tagline" in data:
                    findings.append({
                        "module": "credentials",
                        "severity": "CRITICAL",
                        "port": port,
                        "service": "Elasticsearch",
                        "title": f"Elasticsearch open without auth (port {port})",
                        "description": "Elasticsearch API accessible without credentials.",
                        "recommendation": "Enable X-Pack security or shield. Bind to localhost."
                    })
        except Exception:
            pass
        return findings

    def scan(self):
        c = self.c
        findings = []
        ports_to_check = self.open_ports if self.open_ports else [21, 80, 443, 6379, 9200, 27017]

        checks = {
            21:    (self._try_ftp,           "FTP"),
            6379:  (self._check_redis,       "Redis"),
            27017: (self._check_mongodb,     "MongoDB"),
            9200:  (self._check_elasticsearch, "Elasticsearch"),
        }

        web_ports = [p for p in ports_to_check if p in [80, 443, 8080, 8443, 8000, 8888, 3000, 5000]]

        # Run service-specific checks
        for port, (fn, service) in checks.items():
            if port in ports_to_check:
                print(f"  {c.DIM}→ Checking {service} default credentials (port {port})...{c.RESET}")
                found = fn(port)
                if found:
                    for f in found:
                        print(f"  {c.RED}  [CRITICAL] {f['title']}{c.RESET}")
                    findings.extend(found)
                else:
                    if self.verbose:
                        print(f"  {c.DIM}  {service}: no default creds found{c.RESET}")

        # HTTP Basic Auth checks
        for port in web_ports[:3]:
            print(f"  {c.DIM}→ Checking HTTP admin panels (port {port})...{c.RESET}")
            found = self._try_http_basic(port)
            if found:
                for f in found:
                    print(f"  {c.RED}  [CRITICAL] {f['title']}{c.RESET}")
                findings.extend(found)
            else:
                if self.verbose:
                    print(f"  {c.DIM}  HTTP port {port}: no default auth panels found{c.RESET}")

        if not findings:
            print(f"  {c.GREEN}  No default credentials found.{c.RESET}")

        return {"findings": findings}
