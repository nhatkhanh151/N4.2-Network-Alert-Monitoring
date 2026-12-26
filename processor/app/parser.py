"""Log parser and normalizer for router, switch, firewall, and generic syslog/Loghub lines."""

from datetime import datetime, timezone
import re
import uuid
from typing import Any

from app.sanitizer import sanitize_log

SYSLOG_SEVERITY_MAP = {
    0: "critical",  # Emergency
    1: "critical",  # Alert
    2: "critical",  # Critical
    3: "high",      # Error
    4: "medium",    # Warning
    5: "low",       # Notice
    6: "info",      # Informational
    7: "info",      # Debug
}

TEXT_SEVERITY_MAP = {
    "emerg": "critical",
    "emergency": "critical",
    "alert": "critical",
    "crit": "critical",
    "critical": "critical",
    "err": "high",
    "error": "high",
    "high": "high",
    "warn": "medium",
    "warning": "medium",
    "medium": "medium",
    "notice": "low",
    "low": "low",
    "info": "info",
    "informational": "info",
    "debug": "info",
}

RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>1\s+(?P<ts>\S+)\s+(?P<host>\S+)(?:\s+\S+){2,3}\s+(?:\[[^\]]*\]|-)\s+(?P<body>.*)$"
)
RFC3164_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<body>.*)$"
)
CISCO_MNEMONIC_RE = re.compile(r"%(?P<facility>[A-Z0-9_]+)-(?P<sev>[0-7])-(?P<mnemonic>[A-Z0-9_]+):\s*(?P<msg>.*)")
KV_RE = re.compile(r'(\w+)=("([^"]*)"|(\S+))')
INTERFACE_RE = re.compile(r"\b((?:GigabitEthernet|FastEthernet|TenGigabitEthernet|Ethernet|Eth|Gi|Fa|Vlan)\d+(?:/\d+)*)\b")
IP_IN_TEXT_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

MNEMONIC_EVENT_MAP = {
    "UPDOWN": ("link_status", "LINK_STATE_CHANGE"),
    "PSECURE_VIOLATION": ("security", "PORT_SECURITY_VIOLATION"),
    "TOPOLOGY_CHANGE": ("link_status", "STP_TOPOLOGY_CHANGE"),
    "ADJCHG": ("routing", "OSPF_ADJACENCY_CHANGE"),
    "CPUHOG": ("hardware", "HIGH_CPU_USAGE"),
    "LOGIN_FAILED": ("security", "AUTH_FAILED"),
}


def map_severity(severity_raw: int | None, text_level: str | None = None) -> tuple[str, int]:
    """Normalize numeric syslog severity (0-7) or text level to canonical 5-tier scale."""
    if text_level:
        normalized = TEXT_SEVERITY_MAP.get(text_level.strip().lower())
        if normalized:
            raw = severity_raw if severity_raw is not None else 6
            return normalized, raw
    if severity_raw is not None and 0 <= severity_raw <= 7:
        return SYSLOG_SEVERITY_MAP[severity_raw], severity_raw
    return "info", 6


def _parse_iso_or_rfc3164_ts(ts_str: str | None) -> str:
    now_utc = datetime.now(timezone.utc)
    if not ts_str:
        return now_utc.isoformat().replace("+00:00", "Z")
    try:
        parsed = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except ValueError:
        pass
    try:
        parsed = datetime.strptime(f"{now_utc.year} {ts_str}", "%Y %b %d %H:%M:%S")
        parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.isoformat().replace("+00:00", "Z")
    except ValueError:
        return now_utc.isoformat().replace("+00:00", "Z")


def _infer_device_type(device_name: str, body: str) -> str:
    upper_name = device_name.upper()
    upper_body = body.upper()
    if upper_name.startswith(("FW", "FIREWALL", "PFSENSE", "FGT")) or "ACTION=DENY" in upper_body or "ACTION=DROP" in upper_body:
        return "firewall"
    if upper_name.startswith(("SW", "SWITCH")) or "PORT_SECURITY" in upper_body or "SPANTREE" in upper_body:
        return "switch"
    if upper_name.startswith(("RTR", "ROUTER", "CORE")) or "LINEPROTO" in upper_body or "OSPF" in upper_body or "BGP" in upper_body:
        return "router"
    if "SSHD" in upper_body or "PAM_UNIX" in upper_body or "SUDO" in upper_body:
        return "linux_host"
    return "unknown"


def _parse_kv_pairs(body: str) -> dict[str, str]:
    pairs: dict[str, str] = {}
    for match in KV_RE.finditer(body):
        key = match.group(1).lower()
        val = match.group(3) if match.group(3) is not None else match.group(4)
        pairs[key] = val
    return pairs


def _safe_int(value: str | int | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _build_group_key(device_name: str, event_code: str, interface: str | None, src_ip: str | None) -> str:
    target = interface or src_ip or "global"
    return f"{device_name}|{event_code}|{target}"


def parse_raw_log(raw_line: str, source_protocol: str = "syslog", anonymize_ips: bool = False) -> dict[str, Any]:
    """Parse a raw syslog/file log line into the canonical alert schema."""
    cleaned_raw = sanitize_log(raw_line.strip(), anonymize_ips=anonymize_ips)

    pri: int | None = None
    ts_raw: str | None = None
    device_name = "UNKNOWN-DEVICE"
    body = cleaned_raw

    if match := RFC5424_RE.match(cleaned_raw):
        pri = int(match.group("pri"))
        ts_raw = match.group("ts")
        device_name = match.group("host")
        body = match.group("body")
    elif match := RFC3164_RE.match(cleaned_raw):
        if match.group("pri"):
            pri = int(match.group("pri"))
        ts_raw = match.group("ts")
        device_name = match.group("host")
        body = match.group("body")

    severity_raw = (pri % 8) if pri is not None else None
    device_type = _infer_device_type(device_name, body)
    kv = _parse_kv_pairs(body)

    category = "unparsed"
    event_code = "GENERIC_EVENT"
    message = body
    interface: str | None = kv.get("interface")
    src_ip: str | None = kv.get("src_ip") or kv.get("src") or kv.get("rhost")
    dst_ip: str | None = kv.get("dst_ip") or kv.get("dst")
    src_port = _safe_int(kv.get("src_port") or kv.get("spt"))
    dst_port = _safe_int(kv.get("dst_port") or kv.get("dpt"))
    text_level = kv.get("severity") or kv.get("level")

    lower_body = body.lower()
    if cisco := CISCO_MNEMONIC_RE.search(body):
        mnemonic = cisco.group("mnemonic")
        cisco_sev = int(cisco.group("sev"))
        severity_raw = cisco_sev if severity_raw is None else min(severity_raw, cisco_sev)
        message = cisco.group("msg").strip()
        category, event_code = MNEMONIC_EVENT_MAP.get(mnemonic, ("system", mnemonic))
        if event_code == "LINK_STATE_CHANGE":
            lower_msg = message.lower()
            if "changed state to down" in lower_msg:
                event_code = "LINK_DOWN"
            elif "changed state to up" in lower_msg:
                event_code = "LINK_UP"
    elif kv and ("action" in kv or "event_code" in kv):
        message = kv.get("msg") or body
        action = kv.get("action", "").lower()
        event_hint = kv.get("event_code", "").upper()
        if event_hint:
            event_code = event_hint
            category = kv.get("category", "security")
        elif action in {"deny", "drop", "block"}:
            category = "intrusion_attempt"
            if dst_port == 22 or "ssh" in message.lower():
                event_code = "SSH_BRUTE_FORCE"
            elif "scan" in message.lower():
                event_code = "PORT_SCAN"
            else:
                event_code = "FIREWALL_DENY"
        elif action in {"allow", "accept"}:
            category = "traffic"
            event_code = "FIREWALL_ALLOW"
    elif "possible break-in attempt" in lower_body:
        category = "intrusion_attempt"
        event_code = "BREAK_IN_ATTEMPT"
        if severity_raw is None:
            severity_raw = 3
    elif "invalid user" in lower_body or "failed password" in lower_body or "authentication failure" in lower_body:
        category = "security"
        event_code = "AUTH_FAILED"
        if severity_raw is None:
            severity_raw = 4
    elif "accepted password" in lower_body or "session opened" in lower_body:
        category = "security"
        event_code = "AUTH_SUCCESS"
        if severity_raw is None:
            severity_raw = 6
    elif kv:
        message = kv.get("msg") or body
        category = kv.get("category", "system")
        event_code = kv.get("event_code", "KV_EVENT")

    if not interface:
        if iface_match := INTERFACE_RE.search(message):
            interface = iface_match.group(1)

    if not src_ip and category in {"security", "intrusion_attempt"}:
        if ip_match := IP_IN_TEXT_RE.search(message):
            src_ip = ip_match.group(0)

    severity, final_sev_raw = map_severity(severity_raw, text_level)
    group_key = _build_group_key(device_name, event_code, interface, src_ip)

    alert: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "timestamp": _parse_iso_or_rfc3164_ts(ts_raw),
        "device_name": device_name,
        "device_type": device_type,
        "source_protocol": source_protocol,
        "severity": severity,
        "severity_raw": final_sev_raw,
        "category": category,
        "event_code": event_code,
        "group_key": group_key,
        "message": message,
        "raw_log": cleaned_raw,
    }
    if interface:
        alert["interface"] = interface
    if src_ip:
        alert["src_ip"] = src_ip
    if dst_ip:
        alert["dst_ip"] = dst_ip
    if src_port is not None:
        alert["src_port"] = src_port
    if dst_port is not None:
        alert["dst_port"] = dst_port
    return alert


def normalize_api_alert(payload: dict[str, Any]) -> dict[str, Any]:
    """Normalize a structured JSON alert pushed via the simulated HTTP API."""
    if "raw_log" in payload and not payload.get("device_name"):
        return parse_raw_log(str(payload["raw_log"]), source_protocol="api")

    device_name = str(payload.get("device_name", "API-DEVICE"))
    device_type = str(payload.get("device_type") or _infer_device_type(device_name, str(payload.get("message", ""))))
    severity_raw = _safe_int(payload.get("severity_raw"))
    severity, final_sev_raw = map_severity(severity_raw, payload.get("severity"))
    event_code = str(payload.get("event_code", "API_ALERT"))
    interface = payload.get("interface")
    src_ip = payload.get("src_ip")
    message = sanitize_log(str(payload.get("message", "")))

    alert: dict[str, Any] = {
        "event_id": str(payload.get("event_id") or uuid.uuid4()),
        "timestamp": _parse_iso_or_rfc3164_ts(payload.get("timestamp")),
        "device_name": device_name,
        "device_type": device_type,
        "source_protocol": "api",
        "severity": severity,
        "severity_raw": final_sev_raw,
        "category": str(payload.get("category", "system")),
        "event_code": event_code,
        "group_key": _build_group_key(device_name, event_code, interface, src_ip),
        "message": message,
        "raw_log": sanitize_log(str(payload.get("raw_log") or message)),
    }
    for field in ("interface", "src_ip", "dst_ip"):
        if payload.get(field):
            alert[field] = str(payload[field])
    for int_field in ("src_port", "dst_port"):
        if (val := _safe_int(payload.get(int_field))) is not None:
            alert[int_field] = val
    return alert
