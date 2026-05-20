"""
core/web_scanner.py — Basic web vulnerability scanning
Checks: SQLi, XSS, LFI, open redirects, directory listing, sensitive files, CORS
"""

import urllib.request
import urllib.error
import urllib.parse
import ssl
import re
from core.utils import Colors

# Sensitive file paths to probe
SENSITIVE_PATHS = [
    "/.env", "/.git/HEAD", "/.git/config", "/config.php", "/wp-config.php",
    "/config.yml", "/config.yaml", "/.htaccess", "/web.config",
    "/phpinfo.php", "/info.php", "/test.php", "/server-status",
    "/server-info", "/.DS_Store", "/backup.zip", "/backup.tar.gz",
    "/database.sql", "/db.sql", "/dump.sql", "/robots.txt",
    "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/api/swagger.json", "/api/swagger.yaml", "/swagger.json",
    "/openapi.json", "/.well-known/security.txt", "/admin/config",
    "/.bashrc", "/.bash_history", "/etc/passwd",
]

# XSS test payload
XSS_PAYLOAD = "<script>alert(1)</script>"
XSS_ENCODED = urllib.parse.quote(XSS_PAYLOAD)

# SQLi test payloads
SQLI_PAYLOADS = ["'", "''", "' OR '1'='1", "\" OR \"1\"=\"1"]

# LFI test payloads
LFI_PAYLOADS = ["../../etc/passwd", "../../../etc/passwd", "....//etc/passwd"]

# Open redirect payloads
REDIRECT_PAYLOADS = ["//evil.com", "https://evil.com", "//evil.com/%2f.."]

# Directories that suggest listing
DIR_LISTING_SIGNATURES = ["Index of /", "Directory listing for", "<title>Index of"]


class WebScanner:
    def __init__(self, host, ports, timeout, colors: Colors, verbose=False):
        self.host = host
        self.ports = ports
        self.timeout = timeout
        self.c = colors
        self.verbose = verbose
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE

    def _get(self, url, allow_redirects=False):
        """Simple GET request, returns (status, headers, body_text)."""
        try:
            req = urllib.request.Request(url, headers={
                "User-Agent": "Mozilla/5.0 VulnScan/1.0",
                "Accept": "text/html,application/json,*/*"
            })
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
                body = resp.read(4096).decode("utf-8", errors="ignore")
                return resp.status, dict(resp.headers), body
        except urllib.error.HTTPError as e:
            try:
                body = e.read(1024).decode("utf-8", errors="ignore")
            except Exception:
                body = ""
            return e.code, dict(e.headers), body
        except Exception:
            return None, {}, ""

    def _check_sensitive_files(self, base_url):
        findings = []
        print(f"  {c.DIM}  Probing {len(SENSITIVE_PATHS)} sensitive paths...{c.RESET}".replace("{c.DIM}", ""))
        c = self.c
        print(f"  {c.DIM}  Probing {len(SENSITIVE_PATHS)} sensitive paths...{c.RESET}")
        for path in SENSITIVE_PATHS:
            url = base_url.rstrip("/") + path
            status, headers, body = self._get(url)
            if status in (200, 206):
                # Determine severity
                high_risk = [".env", "config.php", "wp-config.php", ".git", ".htaccess",
                             "web.config", "phpinfo", "passwd", "bash_history", ".sql", ".tar.gz"]
                sev = "CRITICAL" if any(x in path for x in high_risk) else "HIGH"
                color = c.RED
                print(f"  {color}  [{sev}] Sensitive file exposed: {path}{c.RESET}")
                findings.append({
                    "module": "web",
                    "severity": sev,
                    "url": url,
                    "title": f"Sensitive file accessible: {path}",
                    "description": f"Server returned HTTP {status} for {url}. File may contain secrets.",
                    "recommendation": f"Remove or restrict access to {path}."
                })
            elif self.verbose and status is not None:
                print(f"  {c.DIM}  {path}: {status}{c.RESET}")
        return findings

    def _check_directory_listing(self, base_url):
        findings = []
        c = self.c
        dirs = ["/", "/images/", "/uploads/", "/static/", "/assets/", "/files/", "/backup/"]
        for d in dirs:
            url = base_url.rstrip("/") + d
            status, _, body = self._get(url)
            if status == 200 and any(sig in body for sig in DIR_LISTING_SIGNATURES):
                print(f"  {c.YELLOW}  [HIGH] Directory listing enabled: {d}{c.RESET}")
                findings.append({
                    "module": "web",
                    "severity": "HIGH",
                    "url": url,
                    "title": f"Directory listing enabled: {d}",
                    "description": "Server exposes directory contents, revealing file structure and potential secrets.",
                    "recommendation": "Disable directory listing in web server config (Options -Indexes for Apache)."
                })
        return findings

    def _check_cors(self, base_url):
        findings = []
        c = self.c
        evil_origin = "https://evil.com"
        try:
            req = urllib.request.Request(base_url, headers={
                "Origin": evil_origin,
                "User-Agent": "Mozilla/5.0 VulnScan/1.0"
            })
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
                acao = resp.headers.get("Access-Control-Allow-Origin", "")
                acac = resp.headers.get("Access-Control-Allow-Credentials", "")
                if acao == "*":
                    print(f"  {c.YELLOW}  [MEDIUM] CORS: Access-Control-Allow-Origin: *{c.RESET}")
                    findings.append({
                        "module": "web",
                        "severity": "MEDIUM",
                        "url": base_url,
                        "title": "Permissive CORS policy (wildcard origin)",
                        "description": "Server allows any origin via CORS wildcard. May expose sensitive APIs.",
                        "recommendation": "Restrict CORS to specific trusted origins."
                    })
                elif evil_origin in acao:
                    sev = "CRITICAL" if acac.lower() == "true" else "HIGH"
                    print(f"  {c.RED}  [{sev}] CORS reflects arbitrary origin{c.RESET}")
                    findings.append({
                        "module": "web",
                        "severity": sev,
                        "url": base_url,
                        "title": "CORS allows arbitrary origin reflection",
                        "description": f"Server reflects arbitrary Origin header in ACAO. Credentials allowed: {acac}",
                        "recommendation": "Validate Origin header against a strict allowlist."
                    })
        except Exception:
            pass
        return findings

    def _check_xss(self, base_url):
        """Quick reflected XSS probe via URL parameter."""
        findings = []
        c = self.c
        test_params = [f"?q={XSS_ENCODED}", f"?search={XSS_ENCODED}", f"?id={XSS_ENCODED}"]
        for param in test_params:
            url = base_url.rstrip("/") + "/" + param
            status, headers, body = self._get(url)
            if status and XSS_PAYLOAD in body:
                print(f"  {c.RED}  [HIGH] Potential reflected XSS: {param}{c.RESET}")
                findings.append({
                    "module": "web",
                    "severity": "HIGH",
                    "url": url,
                    "title": f"Potential reflected XSS via parameter",
                    "description": f"XSS payload reflected unescaped in response at {url}",
                    "recommendation": "Encode/escape all user input before including in HTML output. Use CSP."
                })
                break
        return findings

    def _check_sqli(self, base_url):
        """Basic SQLi error-based detection."""
        findings = []
        c = self.c
        sqli_errors = [
            "you have an error in your sql syntax",
            "warning: mysql",
            "unclosed quotation mark",
            "quoted string not properly terminated",
            "pg::syntaxerror",
            "sqlite3::exception",
            "org.hibernate",
            "java.sql.sqlexception",
        ]
        test_paths = ["/?id=", "/?page=", "/?cat=", "/?item="]
        for path in test_paths:
            for payload in SQLI_PAYLOADS[:2]:
                url = base_url.rstrip("/") + path + urllib.parse.quote(payload)
                status, _, body = self._get(url)
                if body and any(err in body.lower() for err in sqli_errors):
                    print(f"  {c.RED}  [CRITICAL] SQL error-based SQLi indicator at {path}{c.RESET}")
                    findings.append({
                        "module": "web",
                        "severity": "CRITICAL",
                        "url": url,
                        "title": f"SQL injection indicator at {path}",
                        "description": f"SQL error message returned for payload '{payload}' at {url}",
                        "recommendation": "Use parameterized queries / prepared statements. Never concatenate user input in SQL."
                    })
                    return findings
        return findings

    def _check_open_redirect(self, base_url):
        """Check for open redirect vulnerabilities."""
        findings = []
        c = self.c
        redirect_params = ["?next=", "?url=", "?redirect=", "?redir=", "?return=", "?goto="]
        for param in redirect_params[:3]:
            url = base_url.rstrip("/") + "/" + param + urllib.parse.quote("https://evil.com")
            status, headers, _ = self._get(url)
            location = headers.get("Location", "")
            if location and "evil.com" in location:
                print(f"  {c.YELLOW}  [MEDIUM] Open redirect via {param}{c.RESET}")
                findings.append({
                    "module": "web",
                    "severity": "MEDIUM",
                    "url": url,
                    "title": f"Open redirect vulnerability ({param})",
                    "description": f"Server redirected to attacker-controlled URL via {param}",
                    "recommendation": "Validate redirect targets against an allowlist of trusted URLs."
                })
                break
        return findings

    def scan(self):
        c = self.c
        findings = []

        for port in self.ports:
            scheme = "https" if port in [443, 8443] else "http"
            base_url = f"{scheme}://{self.host}:{port}"
            print(f"  {c.DIM}→ Scanning web vulnerabilities on {base_url}{c.RESET}")

            status, headers, body = self._get(base_url + "/")
            if status is None:
                print(f"  {c.DIM}  No response from {base_url}{c.RESET}")
                continue

            print(f"  {c.GREEN}  HTTP {status} — running web checks...{c.RESET}")

            findings.extend(self._check_sensitive_files(base_url))
            findings.extend(self._check_directory_listing(base_url))
            findings.extend(self._check_cors(base_url))
            findings.extend(self._check_xss(base_url))
            findings.extend(self._check_sqli(base_url))
            findings.extend(self._check_open_redirect(base_url))

        if not findings:
            print(f"  {c.GREEN}  No major web vulnerabilities found.{c.RESET}")

        return {"findings": findings}
