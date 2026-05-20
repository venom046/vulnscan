"""
core/utils.py — Shared utilities: colors, target validation, helpers
"""

import socket
import re
import sys


class Colors:
    def __init__(self, disabled=False):
        if disabled or not sys.stdout.isatty():
            self.RED = self.GREEN = self.YELLOW = self.BLUE = ""
            self.CYAN = self.WHITE = self.MAGENTA = self.RESET = ""
            self.BOLD = self.DIM = self.BG_RED = self.BG_GREEN = ""
            self.BG_YELLOW = ""
        else:
            self.RED     = "\033[91m"
            self.GREEN   = "\033[92m"
            self.YELLOW  = "\033[93m"
            self.BLUE    = "\033[94m"
            self.MAGENTA = "\033[95m"
            self.CYAN    = "\033[96m"
            self.WHITE   = "\033[97m"
            self.RESET   = "\033[0m"
            self.BOLD    = "\033[1m"
            self.DIM     = "\033[2m"
            self.BG_RED    = "\033[41m"
            self.BG_GREEN  = "\033[42m"
            self.BG_YELLOW = "\033[43m"


def validate_target(target: str) -> str:
    """Resolve and validate target to an IP address. Returns IP or None."""
    target = target.strip().lower()
    # Strip protocol if provided
    target = re.sub(r"^https?://", "", target).rstrip("/")
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        return None


def resolve_target(target: str) -> str:
    """Return resolved IP of target."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return target


def severity_color(severity: str, c: Colors) -> str:
    severity = severity.upper()
    if severity == "CRITICAL":
        return c.RED + c.BOLD
    elif severity == "HIGH":
        return c.RED
    elif severity == "MEDIUM":
        return c.YELLOW
    elif severity == "LOW":
        return c.CYAN
    elif severity == "INFO":
        return c.DIM
    return c.RESET


def parse_port_range(port_range: str):
    """Parse port range string like '1-1024' or '22,80,443' into a list of ints."""
    ports = []
    for part in port_range.split(","):
        part = part.strip()
        if "-" in part:
            try:
                start, end = part.split("-")
                ports.extend(range(int(start), int(end) + 1))
            except ValueError:
                pass
        else:
            try:
                ports.append(int(part))
            except ValueError:
                pass
    return sorted(set(p for p in ports if 1 <= p <= 65535))
