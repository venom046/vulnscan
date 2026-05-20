"""
core/header_scanner.py — Detect missing/weak HTTP security headers
"""

import urllib.request
import urllib.error
import ssl
from core.utils import Colors

SECURITY_HEADERS = {
    "strict-transport-security": {
        "severity": "HIGH",
        "description": "Missing HSTS header — browsers won't enforce HTTPS, enabling downgrade attacks.",
        "recommendation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "x-frame-options": {
        "severity": "MEDIUM",
        "description": "Missing X-Frame-Options — site is vulnerable to clickjacking attacks.",
        "recommendation": "Add: X-Frame-Options: DENY or SAMEORIGIN"
    },
    "x-content-type-options": {
        "severity": "MEDIUM",
        "description": "Missing X-Content-Type-Options — MIME-type sniffing attacks possible.",
        "recommendation": "Add: X-Content-Type-Options: nosniff"
    },
    "content-security-policy": {
        "severity": "HIGH",
        "description": "Missing Content-Security-Policy — XSS and injection attacks are easier.",
        "recommendation": "Add a strict CSP header to restrict script sources."
    },
    "x-xss-protection": {
        "severity": "LOW",
        "description": "Missing X-XSS-Protection — older browsers lack reflected XSS protection.",
        "recommendation": "Add: X-XSS-Protection: 1; mode=block"
    },
    "referrer-policy": {
        "severity": "LOW",
        "description": "Missing Referrer-Policy — referrer data leaks to third parties.",
        "recommendation": "Add: Referrer-Policy: no-referrer-when-downgrade"
    },
    "permissions-policy": {
        "severity": "LOW",
        "description": "Missing Permissions-Policy — browser features not restricted.",
        "recommendation": "Add a Permissions-Policy to limit access to camera, mic, geolocation, etc."
    },
}

INFORMATION_DISCLOSURE = {
    "server": ("MEDIUM", "Server header discloses software/version (fingerprinting aid)"),
    "x-powered-by": ("MEDIUM", "X-Powered-By header reveals backend tech stack"),
    "x-aspnet-version": ("MEDIUM", "Reveals ASP.NET version — aids targeted exploitation"),
    "x-aspnetmvc-version": ("LOW", "Reveals ASP.NET MVC version"),
    "via": ("LOW", "Via header discloses proxy/CDN infrastructure"),
}

WEAK_COOKIE_CHECKS = [
    ("httponly", "MEDIUM", "Cookie missing HttpOnly flag — accessible to JS (XSS theft risk)"),
    ("secure",   "HIGH",   "Cookie missing Secure flag — transmitted over plain HTTP"),
    ("samesite", "MEDIUM", "Cookie missing SameSite flag — CSRF attack possible"),
]


class HeaderScanner:
    def __init__(self, host, ports, timeout, colors: Colors, verbose=False):
        self.host = host
        self.ports = ports
        self.timeout = timeout
        self.c = colors
        self.verbose = verbose

    def _fetch_headers(self, url):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 VulnScan/1.0"})
            with urllib.request.urlopen(req, timeout=self.timeout, context=ctx) as resp:
                return dict(resp.headers), resp.status, url
        except urllib.error.HTTPError as e:
            return dict(e.headers), e.code, url
        except Exception:
            return None, None, url

    def scan(self):
        c = self.c
        findings = []
        scanned_urls = []

        for port in self.ports:
            scheme = "https" if port in [443, 8443] else "http"
            url = f"{scheme}://{self.host}:{port}/"
            print(f"  {c.DIM}→ Fetching {url}{c.RESET}")
            headers, status, final_url = self._fetch_headers(url)
            if headers is None:
                print(f"  {c.DIM}  No response on {url}{c.RESET}")
                continue

            scanned_urls.append(url)
            headers_lower = {k.lower(): v for k, v in headers.items()}
            print(f"  {c.GREEN}  HTTP {status} — analysing headers...{c.RESET}")

            # Check missing security headers
            for header, meta in SECURITY_HEADERS.items():
                if header not in headers_lower:
                    sev_color = c.RED if meta["severity"] == "HIGH" else c.YELLOW
                    print(f"  {sev_color}  [MISSING] {header}{c.RESET}")
                    if self.verbose:
                        print(f"  {c.DIM}    └─ {meta['description']}{c.RESET}")
                    findings.append({
                        "module": "headers",
                        "severity": meta["severity"],
                        "url": url,
                        "title": f"Missing security header: {header}",
                        "description": meta["description"],
                        "recommendation": meta["recommendation"]
                    })

            # Check information disclosure headers
            for header, (sev, desc) in INFORMATION_DISCLOSURE.items():
                if header in headers_lower:
                    val = headers_lower[header]
                    sev_color = c.YELLOW
                    print(f"  {sev_color}  [EXPOSED] {header}: {val[:60]}{c.RESET}")
                    findings.append({
                        "module": "headers",
                        "severity": sev,
                        "url": url,
                        "title": f"Information disclosure: {header}",
                        "description": f"{desc} — value: {val}",
                        "recommendation": f"Remove or obscure the '{header}' header from responses."
                    })

            # Check cookie flags
            raw_cookies = headers.get("Set-Cookie", "") or headers.get("set-cookie", "")
            if raw_cookies:
                cookie_lower = raw_cookies.lower()
                for flag, sev, desc in WEAK_COOKIE_CHECKS:
                    if flag not in cookie_lower:
                        sev_color = c.RED if sev == "HIGH" else c.YELLOW
                        print(f"  {sev_color}  [COOKIE]  Missing {flag.upper()} flag{c.RESET}")
                        findings.append({
                            "module": "headers",
                            "severity": sev,
                            "url": url,
                            "title": f"Weak cookie: missing {flag.upper()} flag",
                            "description": desc,
                            "recommendation": f"Add {flag} attribute to Set-Cookie header."
                        })

        if not scanned_urls:
            print(f"  {c.DIM}No web services reachable on tested ports.{c.RESET}")

        ok_count = (len(SECURITY_HEADERS) * len(scanned_urls)) - len([f for f in findings if f["module"] == "headers" and "Missing security header" in f.get("title","")])
        print(f"\n  {c.DIM}Header issues found: {len(findings)}{c.RESET}")

        return {"scanned_urls": scanned_urls, "findings": findings}
