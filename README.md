
 ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
 ██║   ██║██║   ██║██║     ████╗  ██║██╔════╝██╔════╝██╔══██╗████╗  ██║
 ██║   ██║██║   ██║██║     ██╔██╗ ██║███████╗██║     ███████║██╔██╗ ██║
 ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║╚════██║██║     ██╔══██║██║╚██╗██║
  ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║███████║╚██████╗██║  ██║██║ ╚████║
   ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
```

**Automatic Vulnerability Scanner · Kali Linux Edition**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-557C94?style=flat-square&logo=linux)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen?style=flat-square)
![Modules](https://img.shields.io/badge/Modules-5-orange?style=flat-square)

*A powerful, modular network and web vulnerability scanner built for penetration testers.*  
*Runs entirely on Python 3 standard library — no pip installs required.*

</div>

---

## Overview

VulnScan is a command-line vulnerability assessment tool designed for security professionals and CTF players running Kali Linux. It chains five scanning modules into a single automated workflow — from TCP port discovery to web vulnerability probing — and produces colour-coded terminal output alongside exportable JSON or TXT reports.

All five modules run sequentially and share discovered context (e.g. open ports feed directly into the web and SSL scanners), making it smarter than running standalone tools independently.

---

## Features

### 5 Scanning Modules

| # | Module | What It Detects |
|---|--------|-----------------|
| 1 | **Port Scanner** | Open TCP ports across any range, service fingerprinting, risky service flags (Telnet, RDP, Redis, SMB, VNC…) |
| 2 | **Header Scanner** | Missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy; weak cookie flags; server version disclosure |
| 3 | **SSL/TLS Scanner** | Expired / self-signed certificates, hostname mismatch, deprecated TLS 1.0/1.1, weak ciphers (RC4, DES, NULL, EXPORT) |
| 4 | **Credential Scanner** | Unauthenticated Redis, MongoDB, Elasticsearch; FTP anonymous login; HTTP Basic Auth with default passwords |
| 5 | **Web Scanner** | Exposed `.env`/`.git`/config files, directory listing, CORS misconfiguration, reflected XSS indicators, SQL error-based injection, open redirects |

### Reporting
- Colour-coded terminal output (CRITICAL → LOW severity)
- Export to **JSON** (`-o report.json`) or **plain text** (`-o report.txt`)
- Every finding includes a title, description, and concrete remediation recommendation

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/vulnscan.git
cd vulnscan

# 2. Run the one-time setup (creates global 'vulnscan' command)
bash setup.sh

# 3. Reload your shell
source ~/.bashrc
```

> Requires Python 3.8+. No third-party packages needed. `paramiko` is optionally installed by `setup.sh` for enhanced SSH checks.

---

## Usage

```
vulnscan <target> [options]
```

| Flag | Default | Description |
|------|---------|-------------|
| `-p, --ports` | `1-1024` | Port range — e.g. `1-65535` or `22,80,443` |
| `-t, --threads` | `100` | Concurrent threads for port scanning |
| `--timeout` | `2.0` | Per-connection timeout in seconds |
| `-o, --output` | — | Save report to `.json` or `.txt` |
| `-v, --verbose` | off | Show all probes, not just findings |
| `--no-color` | off | Disable ANSI colours (for piping/logging) |
| `--skip-ports` | — | Skip the port scanner module |
| `--skip-headers` | — | Skip HTTP header analysis |
| `--skip-ssl` | — | Skip SSL/TLS analysis |
| `--skip-creds` | — | Skip default credential checks |
| `--skip-web` | — | Skip web vulnerability scan |

### Examples

```bash
# Standard scan — ports 1-1024
vulnscan 192.168.1.1

# Full scan — all ports, faster threads, save JSON report
vulnscan 192.168.1.1 -p 1-65535 -t 300 -o report.json

# Web-only scan of a domain (verbose)
vulnscan example.com --skip-ports --skip-creds --skip-ssl -v

# Targeted port list with text report
vulnscan 10.0.0.5 -p 80,443,8080,8443 -o results.txt

# Slow, thorough scan with 3s timeout
vulnscan target.local -p 1-65535 --timeout 3.0 -t 50 -v
```

---

## Project Structure

```
vulnscan/
├── vulnscan.py               ← Entry point & scan orchestrator
├── setup.sh                  ← One-time Kali Linux installer
├── requirements.txt          ← Optional dependencies
├── README.md
└── core/
    ├── __init__.py
    ├── banner.py             ← ASCII art banner
    ├── utils.py              ← Colors, port parser, target resolver
    ├── port_scanner.py       ← Module 1 — TCP port scan
    ├── header_scanner.py     ← Module 2 — HTTP security headers
    ├── ssl_scanner.py        ← Module 3 — SSL/TLS analysis
    ├── credential_scanner.py ← Module 4 — Default credentials
    ├── web_scanner.py        ← Module 5 — Web vulnerabilities
    └── reporter.py           ← Terminal summary + file export
```

---

## Severity Legend

| Severity | Terminal Color | Meaning |
|----------|---------------|---------|
| `CRITICAL` | **Bold Red** | Immediate exploitation possible — act now |
| `HIGH` | Red | Serious vulnerability, fix urgently |
| `MEDIUM` | Yellow | Notable weakness, should be addressed |
| `LOW` | Cyan | Minor issue / best-practice deviation |
| `INFO` | Dim | Informational, no direct risk |

---

## Extending VulnScan

Adding a new module takes three steps:

1. Create `core/my_module.py` with a class that returns `{"findings": [...]}`
2. Import it in `vulnscan.py`
3. Add the scan call inside `run_scan()`

Each finding should be a dict with keys: `module`, `severity`, `title`, `description`, `recommendation`.

---

## Legal Disclaimer

> **For authorized security testing only.**  
> This tool must only be used on systems you own or have **explicit written permission** to test.  
> Unauthorized use may violate the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act, or equivalent laws in your jurisdiction.  
> The author assumes no liability for misuse.

---

## License

MIT License — see [LICENSE](LICENSE) for details.
