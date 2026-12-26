"""Unit tests for parser, sanitizer, and correlator."""

from datetime import datetime, timedelta, timezone
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.correlator import AlertCorrelator
from app.parser import normalize_api_alert, parse_raw_log
from app.sanitizer import sanitize_log


def test_parse_router_cisco_link_down():
    line = "<187>Nov 26 16:50:00 RTR-CORE-01 %LINEPROTO-3-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to down"
    alert = parse_raw_log(line, source_protocol="syslog")
    assert alert["device_name"] == "RTR-CORE-01"
    assert alert["device_type"] == "router"
    assert alert["severity"] == "high"
    assert alert["category"] == "link_status"
    assert alert["event_code"] == "LINK_DOWN"
    assert alert["interface"] == "GigabitEthernet0/1"


def test_parse_switch_port_security():
    line = "<186>Nov 26 16:50:05 SW-ACCESS-02 %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation on port FastEthernet0/12"
    alert = parse_raw_log(line, source_protocol="syslog")
    assert alert["device_name"] == "SW-ACCESS-02"
    assert alert["device_type"] == "switch"
    assert alert["severity"] == "critical"
    assert alert["event_code"] == "PORT_SECURITY_VIOLATION"
    assert alert["interface"] == "FastEthernet0/12"


def test_parse_firewall_rfc5424_kv():
    line = '<132>1 2026-11-26T09:50:10Z FW-EDGE-01 - - - action=deny src_ip=198.51.100.25 dst_ip=192.0.2.10 dst_port=22 proto=TCP msg="Failed SSH login"'
    alert = parse_raw_log(line, source_protocol="syslog")
    assert alert["device_name"] == "FW-EDGE-01"
    assert alert["device_type"] == "firewall"
    assert alert["severity"] == "medium"
    assert alert["event_code"] == "SSH_BRUTE_FORCE"
    assert alert["src_ip"] == "198.51.100.25"
    assert alert["dst_ip"] == "192.0.2.10"
    assert alert["dst_port"] == 22


def test_parse_malformed_fallback():
    alert = parse_raw_log("random unformatted garbage log line", source_protocol="file")
    assert alert["device_type"] == "unknown"
    assert alert["category"] == "unparsed"
    assert alert["source_protocol"] == "file"


def test_sanitizer_redacts_credentials_and_keeps_rfc5737():
    raw = 'Nov 26 16:50:00 RTR-01 password=MySecret123 snmp-server community public123 src_ip=198.51.100.25 real_ip=8.8.8.8'
    cleaned = sanitize_log(raw, anonymize_ips=True)
    assert "MySecret123" not in cleaned
    assert "public123" not in cleaned
    assert "***REDACTED***" in cleaned
    assert "198.51.100.25" in cleaned
    assert "8.8.8.8" not in cleaned


def test_correlator_dedup_and_flapping():
    correlator = AlertCorrelator(flapping_threshold=3)
    base_ts = datetime(2026, 11, 26, 9, 50, 0, tzinfo=timezone.utc)
    alerts = []
    for i in range(4):
        ts = (base_ts + timedelta(seconds=i * 5)).isoformat().replace("+00:00", "Z")
        event_code = "LINK_DOWN" if i % 2 == 0 else "LINK_UP"
        alerts.append(
            normalize_api_alert(
                {
                    "timestamp": ts,
                    "device_name": "RTR-CORE-01",
                    "device_type": "router",
                    "severity": "high",
                    "category": "link_status",
                    "event_code": event_code,
                    "interface": "GigabitEthernet0/1",
                    "message": f"Interface changed state ({event_code})",
                }
            )
        )

    incidents = correlator.process_alerts(alerts)
    rules = {inc["rule_name"]: inc for inc in incidents}
    assert "DEDUP_GROUP" in rules
    assert "LINK_FLAPPING" in rules
    assert rules["LINK_FLAPPING"]["count"] >= 3


def test_correlator_bruteforce():
    correlator = AlertCorrelator(bruteforce_threshold=10)
    base_ts = datetime(2026, 11, 26, 9, 55, 0, tzinfo=timezone.utc)
    alerts = []
    for i in range(12):
        ts = (base_ts + timedelta(seconds=i)).isoformat().replace("+00:00", "Z")
        alerts.append(
            normalize_api_alert(
                {
                    "timestamp": ts,
                    "device_name": "FW-EDGE-01",
                    "device_type": "firewall",
                    "severity": "medium",
                    "category": "intrusion_attempt",
                    "event_code": "SSH_BRUTE_FORCE",
                    "src_ip": "198.51.100.25",
                    "dst_port": 22,
                    "message": "Blocked SSH attempt",
                }
            )
        )

    incidents = correlator.process_alerts(alerts)
    bf = [inc for inc in incidents if inc["rule_name"] == "PORT_SCAN_OR_BRUTEFORCE"]
    assert len(bf) == 1
    assert bf[0]["severity"] == "critical"
    assert bf[0]["count"] == 12


def test_parse_loghub_openssh_and_linux_with_anonymization():
    ssh_line = "Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2"
    linux_line = "Jun 14 15:16:01 combo sshd(pam_unix)[19939]: authentication failure; logname= uid=0 euid=0 tty=NODEVssh ruser= rhost=218.188.2.4"

    ssh_alert = parse_raw_log(ssh_line, source_protocol="file", anonymize_ips=True)
    linux_alert = parse_raw_log(linux_line, source_protocol="file", anonymize_ips=True)

    assert ssh_alert["device_type"] == "linux_host"
    assert ssh_alert["event_code"] == "AUTH_FAILED"
    assert ssh_alert["severity"] == "medium"
    assert ssh_alert["src_ip"].startswith("198.51.100.")
    assert "173.234.31.186" not in ssh_alert["raw_log"]

    assert linux_alert["device_type"] == "linux_host"
    assert linux_alert["event_code"] == "AUTH_FAILED"
    assert linux_alert["src_ip"].startswith("198.51.100.")
    assert "218.188.2.4" not in linux_alert["raw_log"]
