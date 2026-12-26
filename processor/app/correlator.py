"""Deduplication, correlation rules, and threshold alerting engine."""

from collections import defaultdict, deque
from datetime import datetime, timezone
import hashlib
from threading import Lock
from typing import Any


def _parse_ts_seconds(iso_ts: str) -> float:
    try:
        dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return datetime.now(timezone.utc).timestamp()


def _prune_window(dq: deque[float], now_sec: float, window_sec: int) -> None:
    cutoff = now_sec - window_sec
    while dq and dq[0] < cutoff:
        dq.popleft()


class AlertCorrelator:
    """In-memory sliding-window deduplication, correlation, and threshold engine."""

    def __init__(
        self,
        dedup_window_sec: int = 300,
        bruteforce_window_sec: int = 60,
        bruteforce_threshold: int = 10,
        flapping_window_sec: int = 120,
        flapping_threshold: int = 3,
        spike_window_sec: int = 60,
        spike_threshold: int = 20,
    ) -> None:
        self.dedup_window_sec = dedup_window_sec
        self.bruteforce_window_sec = bruteforce_window_sec
        self.bruteforce_threshold = bruteforce_threshold
        self.flapping_window_sec = flapping_window_sec
        self.flapping_threshold = flapping_threshold
        self.spike_window_sec = spike_window_sec
        self.spike_threshold = spike_threshold

        self._lock = Lock()
        self._active_incidents: dict[str, dict[str, Any]] = {}
        self._incident_last_sec: dict[str, float] = {}
        self._bruteforce_windows: dict[str, deque[float]] = defaultdict(deque)
        self._flapping_windows: dict[str, deque[float]] = defaultdict(deque)
        self._spike_windows: dict[str, deque[float]] = defaultdict(deque)

    def _upsert_incident(
        self,
        key: str,
        rule_name: str,
        alert: dict[str, Any],
        severity: str,
        summary: str,
        now_sec: float,
        window_sec: int,
        initial_count: int = 1,
    ) -> dict[str, Any]:
        ts_iso = alert["timestamp"]
        existing = self._active_incidents.get(key)
        last_sec = self._incident_last_sec.get(key, 0.0)

        if existing and (now_sec - last_sec) <= window_sec:
            existing["count"] += 1
            existing["last_seen"] = ts_iso
            existing["severity"] = severity
            existing["summary"] = summary
            self._incident_last_sec[key] = now_sec
            return dict(existing)

        incident_id = hashlib.sha1(f"{key}|{ts_iso}".encode("utf-8")).hexdigest()[:16]
        incident: dict[str, Any] = {
            "incident_id": incident_id,
            "group_key": key,
            "rule_name": rule_name,
            "device_name": alert["device_name"],
            "device_type": alert["device_type"],
            "severity": severity,
            "category": alert["category"],
            "status": "open",
            "count": initial_count,
            "first_seen": ts_iso,
            "last_seen": ts_iso,
            "summary": summary,
        }
        if alert.get("src_ip"):
            incident["src_ip"] = alert["src_ip"]
        if alert.get("interface"):
            incident["interface"] = alert["interface"]

        self._active_incidents[key] = incident
        self._incident_last_sec[key] = now_sec
        return dict(incident)

    def process_alerts(self, alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Process a batch of normalized alerts and return incident docs to upsert."""
        upserts: dict[str, dict[str, Any]] = {}

        with self._lock:
            for alert in alerts:
                now_sec = _parse_ts_seconds(alert["timestamp"])
                device_name = alert["device_name"]
                event_code = alert["event_code"]

                # 1. Deduplication for non-info alerts (or all non-allow alerts)
                if alert["severity"] in {"critical", "high", "medium", "low"}:
                    dedup_key = alert["group_key"]
                    inc = self._upsert_incident(
                        key=dedup_key,
                        rule_name="DEDUP_GROUP",
                        alert=alert,
                        severity=alert["severity"],
                        summary=f"Grouped {event_code} on {device_name}: {alert['message']}",
                        now_sec=now_sec,
                        window_sec=self.dedup_window_sec,
                    )
                    upserts[inc["incident_id"]] = inc

                # 2. Correlation: Firewall brute-force / port scan
                src_ip = alert.get("src_ip")
                if src_ip and event_code in {"FIREWALL_DENY", "SSH_BRUTE_FORCE", "PORT_SCAN"}:
                    bf_key = f"CORR|BRUTEFORCE|{device_name}|{src_ip}"
                    dq = self._bruteforce_windows[bf_key]
                    dq.append(now_sec)
                    _prune_window(dq, now_sec, self.bruteforce_window_sec)
                    if len(dq) >= self.bruteforce_threshold:
                        inc = self._upsert_incident(
                            key=bf_key,
                            rule_name="PORT_SCAN_OR_BRUTEFORCE",
                            alert=alert,
                            severity="critical",
                            summary=f"Detected {len(dq)} blocked attempts from {src_ip} on {device_name} within {self.bruteforce_window_sec}s",
                            now_sec=now_sec,
                            window_sec=self.bruteforce_window_sec,
                            initial_count=len(dq),
                        )
                        upserts[inc["incident_id"]] = inc

                # 3. Correlation: Interface link flapping
                interface = alert.get("interface")
                if interface and event_code in {"LINK_DOWN", "LINK_UP"}:
                    flap_key = f"CORR|FLAPPING|{device_name}|{interface}"
                    dq = self._flapping_windows[flap_key]
                    dq.append(now_sec)
                    _prune_window(dq, now_sec, self.flapping_window_sec)
                    if len(dq) >= self.flapping_threshold:
                        inc = self._upsert_incident(
                            key=flap_key,
                            rule_name="LINK_FLAPPING",
                            alert=alert,
                            severity="high",
                            summary=f"Interface {interface} on {device_name} flapped {len(dq)} times within {self.flapping_window_sec}s",
                            now_sec=now_sec,
                            window_sec=self.flapping_window_sec,
                            initial_count=len(dq),
                        )
                        upserts[inc["incident_id"]] = inc

                # 4. Threshold: High/Critical spike per device
                if alert["severity"] in {"critical", "high"}:
                    spike_key = f"THRESH|SPIKE|{device_name}"
                    dq = self._spike_windows[spike_key]
                    dq.append(now_sec)
                    _prune_window(dq, now_sec, self.spike_window_sec)
                    if len(dq) >= self.spike_threshold:
                        inc = self._upsert_incident(
                            key=spike_key,
                            rule_name="HIGH_SEVERITY_SPIKE",
                            alert=alert,
                            severity="critical",
                            summary=f"{device_name} exceeded {self.spike_threshold} high/critical alerts ({len(dq)} in {self.spike_window_sec}s)",
                            now_sec=now_sec,
                            window_sec=self.spike_window_sec,
                            initial_count=len(dq),
                        )
                        upserts[inc["incident_id"]] = inc

        return list(upserts.values())
