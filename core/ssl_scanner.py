"""
core/ssl_scanner.py — SSL/TLS certificate and protocol vulnerability checks
"""

import ssl
import socket
import datetime
from core.utils import Colors


class SSLScanner:
    def __init__(self, host, ports, colors: Colors, verbose=False):
        self.host = host
        self.ports = ports
        self.c = colors
        self.verbose = verbose

    def _get_cert(self, port):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((self.host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    return cert, cipher, version
        except Exception as e:
            return None, None, str(e)

    def _check_weak_protocols(self, host, port):
        """Check if server accepts SSLv2, SSLv3, or TLS 1.0/1.1."""
        weak = []
        test_protocols = [
            ("TLSv1",   ssl.PROTOCOL_TLS_CLIENT, "TLS 1.0"),
            ("TLSv1_1", ssl.PROTOCOL_TLS_CLIENT, "TLS 1.1"),
        ]
        for attr, proto, label in test_protocols:
            try:
                ctx = ssl.SSLContext(proto)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                # Force max version to test specific protocol
                if hasattr(ssl, 'TLSVersion'):
                    if label == "TLS 1.0":
                        ctx.maximum_version = ssl.TLSVersion.TLSv1
                        ctx.minimum_version = ssl.TLSVersion.TLSv1
                    elif label == "TLS 1.1":
                        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
                        ctx.minimum_version = ssl.TLSVersion.TLSv1_1
                with socket.create_connection((host, port), timeout=3) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host):
                        weak.append(label)
            except Exception:
                pass
        return weak

    def scan(self):
        c = self.c
        findings = []

        for port in self.ports:
            print(f"  {c.DIM}→ Checking SSL/TLS on {self.host}:{port}{c.RESET}")
            cert, cipher, version = self._get_cert(port)

            if cert is None:
                print(f"  {c.DIM}  No SSL/TLS on port {port} ({version}){c.RESET}")
                continue

            print(f"  {c.GREEN}  TLS version : {version}{c.RESET}")
            print(f"  {c.DIM}  Cipher suite: {cipher[0] if cipher else 'unknown'}{c.RESET}")

            # ── Certificate Expiry ──────────────────────────────
            not_after_str = cert.get("notAfter", "")
            if not_after_str:
                try:
                    not_after = datetime.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                    now = datetime.datetime.utcnow()
                    days_left = (not_after - now).days

                    if days_left < 0:
                        print(f"  {c.RED}  [CRITICAL] Certificate EXPIRED {abs(days_left)} days ago!{c.RESET}")
                        findings.append({
                            "module": "ssl",
                            "severity": "CRITICAL",
                            "port": port,
                            "title": f"SSL certificate expired (port {port})",
                            "description": f"Certificate expired {abs(days_left)} days ago on {not_after_str}.",
                            "recommendation": "Renew the SSL certificate immediately."
                        })
                    elif days_left < 14:
                        print(f"  {c.RED}  [HIGH] Certificate expires in {days_left} days!{c.RESET}")
                        findings.append({
                            "module": "ssl",
                            "severity": "HIGH",
                            "port": port,
                            "title": f"SSL certificate expiring soon (port {port})",
                            "description": f"Certificate expires in {days_left} days ({not_after_str}).",
                            "recommendation": "Renew the SSL certificate before expiry."
                        })
                    elif days_left < 30:
                        print(f"  {c.YELLOW}  [MEDIUM] Certificate expires in {days_left} days{c.RESET}")
                        findings.append({
                            "module": "ssl",
                            "severity": "MEDIUM",
                            "port": port,
                            "title": f"SSL certificate expiring within 30 days (port {port})",
                            "description": f"Certificate expires in {days_left} days ({not_after_str}).",
                            "recommendation": "Plan certificate renewal soon."
                        })
                    else:
                        print(f"  {c.GREEN}  Certificate valid for {days_left} days{c.RESET}")
                except ValueError:
                    pass

            # ── Self-Signed Check ────────────────────────────────
            subject = dict(x[0] for x in cert.get("subject", []))
            issuer  = dict(x[0] for x in cert.get("issuer", []))
            if subject == issuer:
                print(f"  {c.YELLOW}  [MEDIUM] Self-signed certificate detected{c.RESET}")
                findings.append({
                    "module": "ssl",
                    "severity": "MEDIUM",
                    "port": port,
                    "title": f"Self-signed SSL certificate (port {port})",
                    "description": "Certificate is self-signed, not issued by a trusted CA. Clients will see warnings.",
                    "recommendation": "Use a certificate from a trusted CA (e.g. Let's Encrypt)."
                })

            # ── Subject/CN Check ─────────────────────────────────
            cn = subject.get("commonName", "")
            san_list = [v for _, v in cert.get("subjectAltName", [])]
            host_covered = (
                self.host in san_list or
                self.host == cn or
                any(s.startswith("*.") and self.host.endswith(s[1:]) for s in san_list)
            )
            if not host_covered and cn:
                print(f"  {c.YELLOW}  [MEDIUM] Hostname mismatch: cert CN={cn}{c.RESET}")
                findings.append({
                    "module": "ssl",
                    "severity": "MEDIUM",
                    "port": port,
                    "title": f"SSL hostname mismatch (port {port})",
                    "description": f"Certificate CN={cn} does not match the scanned host '{self.host}'.",
                    "recommendation": "Ensure the certificate covers this hostname/SAN."
                })
            else:
                if self.verbose:
                    print(f"  {c.DIM}  CN={cn} — hostname OK{c.RESET}")

            # ── Weak Cipher ──────────────────────────────────────
            if cipher:
                cipher_name = cipher[0].upper()
                weak_keywords = ["RC4","DES","3DES","MD5","EXPORT","NULL","ANON","ADH","AECDH"]
                for kw in weak_keywords:
                    if kw in cipher_name:
                        print(f"  {c.RED}  [HIGH] Weak cipher suite: {cipher_name}{c.RESET}")
                        findings.append({
                            "module": "ssl",
                            "severity": "HIGH",
                            "port": port,
                            "title": f"Weak cipher suite in use (port {port})",
                            "description": f"Server negotiated weak cipher: {cipher_name}",
                            "recommendation": "Disable weak/legacy ciphers and prefer AES-GCM, ChaCha20."
                        })

            # ── Old TLS Versions ─────────────────────────────────
            if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                print(f"  {c.RED}  [HIGH] Deprecated TLS version: {version}{c.RESET}")
                findings.append({
                    "module": "ssl",
                    "severity": "HIGH",
                    "port": port,
                    "title": f"Deprecated TLS version in use: {version} (port {port})",
                    "description": f"Server negotiated {version} which is deprecated and insecure.",
                    "recommendation": "Disable TLS 1.0/1.1 and enforce TLS 1.2 or 1.3."
                })

        if not findings:
            print(f"  {c.GREEN}  No critical SSL issues found.{c.RESET}")

        return {"findings": findings}
