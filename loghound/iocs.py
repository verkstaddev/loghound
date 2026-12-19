"""Indicator extraction and defanging helpers."""

from __future__ import annotations

from .models import Finding


def defang_ip(ip: str) -> str:
    """Defang an IP address for safe sharing in reports and tickets."""
    if ":" in ip:
        return f"[{ip}]"
    return ip.replace(".", "[.]")


def collect_iocs(findings: list[Finding]) -> dict[str, list[str]]:
    """Return sorted source IPs from findings, as-is and defanged."""
    ips = sorted({finding.src_ip for finding in findings if finding.src_ip})
    return {"ips": ips, "defanged": [defang_ip(ip) for ip in ips]}
