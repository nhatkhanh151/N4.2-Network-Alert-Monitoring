"""Sanitization helpers to strip credentials and sensitive network details."""

import hashlib
import ipaddress
import re

CREDENTIAL_PATTERNS = [
    re.compile(
        r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|community)\s*([=:])\s*(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
    ),
    re.compile(r"(?i)\b(snmp-server\s+community)\s+([^\s]+)"),
]

IPV4_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

SAFE_LAB_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),      # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),   # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),    # RFC 5737 TEST-NET-3
    ipaddress.ip_network("10.10.0.0/16"),      # Lab internal subnet
]


def _is_safe_lab_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in SAFE_LAB_NETWORKS)


def _anonymize_ip_match(match: re.Match[str]) -> str:
    ip_str = match.group(0)
    if _is_safe_lab_ip(ip_str):
        return ip_str
    digest = hashlib.sha256(ip_str.encode("utf-8")).digest()
    # Map non-lab IPs deterministically into RFC 5737 TEST-NET-2 (198.51.100.1-254)
    host_octet = (digest[0] % 254) + 1
    return f"198.51.100.{host_octet}"


def sanitize_log(raw_log: str, anonymize_ips: bool = False) -> str:
    """Redact credentials/community strings and optionally anonymize non-lab IPs."""
    cleaned = CREDENTIAL_PATTERNS[0].sub(r"\1\2***REDACTED***", raw_log)
    cleaned = CREDENTIAL_PATTERNS[1].sub(r"\1 ***REDACTED***", cleaned)
    if anonymize_ips:
        cleaned = IPV4_PATTERN.sub(_anonymize_ip_match, cleaned)
    return cleaned
