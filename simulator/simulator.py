"""Network alert simulator for Router, Switch, and Firewall (Syslog UDP / File / HTTP API)."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import socket
import time
import urllib.request

DEFAULT_LOG_FILE = Path(__file__).resolve().parent.parent / "data" / "sim_logs" / "network.log"

ATTACKER_IPS = ["198.51.100.25", "203.0.113.44", "198.51.100.77"]
TARGET_IPS = ["192.0.2.10", "192.0.2.20", "10.10.20.5"]
INTERFACES = ["GigabitEthernet0/1", "GigabitEthernet0/2", "FastEthernet0/12"]


def _rfc3164_ts() -> str:
    return datetime.now(timezone.utc).strftime("%b %d %H:%M:%S")


def _iso_ts() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def generate_mixed_event() -> str:
    choice = random.choice(["router_link", "router_ospf", "switch_psec", "switch_stp", "fw_deny", "fw_allow"])
    ts3164 = _rfc3164_ts()
    ts_iso = _iso_ts()
    iface = random.choice(INTERFACES)
    src_ip = random.choice(ATTACKER_IPS)
    dst_ip = random.choice(TARGET_IPS)

    if choice == "router_link":
        state = random.choice(["down", "up"])
        sev = 3 if state == "down" else 5
        return f"<{184 + sev}>{ts3164} RTR-CORE-01 %LINEPROTO-{sev}-UPDOWN: Line protocol on Interface {iface}, changed state to {state}"
    if choice == "router_ospf":
        return f"<189>{ts3164} RTR-EDGE-02 %OSPF-5-ADJCHG: Process 1, Nbr {dst_ip} on {iface} from FULL to DOWN, Neighbor Down: Dead timer expired"
    if choice == "switch_psec":
        return f"<186>{ts3164} SW-ACCESS-02 %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC 00:11:22:33:44:55 on port {iface}"
    if choice == "switch_stp":
        return f"<188>{ts3164} SW-DIST-01 %SPANTREE-4-TOPOLOGY_CHANGE: Topology change detected on {iface}"
    if choice == "fw_deny":
        port = random.choice([22, 23, 3389, 445])
        return f'<132>1 {ts_iso} FW-EDGE-01 - - - action=deny src_ip={src_ip} dst_ip={dst_ip} dst_port={port} proto=TCP msg="Blocked unauthorized connection attempt"'
    return f'<134>1 {ts_iso} FW-EDGE-01 - - - action=allow src_ip=10.10.10.15 dst_ip={dst_ip} dst_port=443 proto=TCP msg="Allowed outbound HTTPS session"'


def generate_flapping_burst(device: str = "RTR-CORE-01", interface: str = "GigabitEthernet0/1", pairs: int = 3) -> list[str]:
    events = []
    for _ in range(pairs):
        ts = _rfc3164_ts()
        events.append(f"<187>{ts} {device} %LINEPROTO-3-UPDOWN: Line protocol on Interface {interface}, changed state to down")
        events.append(f"<189>{ts} {device} %LINEPROTO-5-UPDOWN: Line protocol on Interface {interface}, changed state to up")
    return events


def generate_bruteforce_burst(src_ip: str = "198.51.100.25", count: int = 12) -> list[str]:
    events = []
    for i in range(count):
        ts_iso = _iso_ts()
        port = 22 if i % 2 == 0 else 2200 + i
        events.append(
            f'<132>1 {ts_iso} FW-EDGE-01 - - - action=deny src_ip={src_ip} dst_ip=192.0.2.10 dst_port={port} proto=TCP msg="Failed SSH login attempt"'
        )
    return events


def send_syslog_udp(lines: list[str], host: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for line in lines:
            sock.sendto(line.encode("utf-8"), (host, port))


def write_to_file(lines: list[str], log_file: Path) -> None:
    log_file.parent.mkdir(parents=True, exist_ok=True)
    with log_file.open("a", encoding="utf-8") as fh:
        for line in lines:
            fh.write(line + "\n")


def send_via_api(lines: list[str], api_url: str) -> None:
    payload = [{"raw_log": line} for line in lines]
    req = urllib.request.Request(
        api_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        resp.read()


def emit_batch(lines: list[str], mode: str, host: str, port: int, log_file: Path, api_url: str) -> None:
    if mode == "syslog":
        send_syslog_udp(lines, host, port)
    elif mode == "file":
        write_to_file(lines, log_file)
    elif mode == "api":
        send_via_api(lines, api_url)


def main() -> None:
    parser = argparse.ArgumentParser(description="Network device alert simulator")
    parser.add_argument("--mode", choices=["syslog", "file", "api"], default="syslog")
    parser.add_argument("--scenario", choices=["mixed", "flapping", "bruteforce", "loadtest"], default="mixed")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5514)
    parser.add_argument("--log-file", type=Path, default=DEFAULT_LOG_FILE)
    parser.add_argument("--api-url", default="http://127.0.0.1:8000/api/alerts")
    parser.add_argument("--count", type=int, default=20, help="Total events for mixed/loadtest")
    parser.add_argument("--rate", type=int, default=100, help="Events per second in loadtest mode")
    args = parser.parse_args()

    start = time.perf_counter()
    sent = 0

    if args.scenario == "flapping":
        lines = generate_flapping_burst()
        emit_batch(lines, args.mode, args.host, args.port, args.log_file, args.api_url)
        sent = len(lines)
    elif args.scenario == "bruteforce":
        lines = generate_bruteforce_burst()
        emit_batch(lines, args.mode, args.host, args.port, args.log_file, args.api_url)
        sent = len(lines)
    elif args.scenario == "mixed":
        for _ in range(args.count):
            emit_batch([generate_mixed_event()], args.mode, args.host, args.port, args.log_file, args.api_url)
            sent += 1
            time.sleep(0.1)
    elif args.scenario == "loadtest":
        batch_size = min(100, max(10, args.rate // 5))
        interval = batch_size / max(1, args.rate)
        while sent < args.count:
            current_batch = min(batch_size, args.count - sent)
            lines = [generate_mixed_event() for _ in range(current_batch)]
            emit_batch(lines, args.mode, args.host, args.port, args.log_file, args.api_url)
            sent += current_batch
            time.sleep(interval)

    elapsed = time.perf_counter() - start
    eps = sent / elapsed if elapsed > 0 else sent
    print(f"Sent {sent} events via {args.mode} ({args.scenario}) in {elapsed:.2f}s ({eps:.1f} events/s)")


if __name__ == "__main__":
    main()
