"""Basic load test and baseline KPI measurement script against Processor + OpenSearch."""

import argparse
from datetime import datetime, timezone
import json
import sys
import time
import urllib.request

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "simulator"))
import simulator  # noqa: E402


def _get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post_json(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def count_docs(opensearch_url: str, index_pattern: str, query: dict | None = None) -> int:
    body = {"query": query} if query else {"query": {"match_all": {}}}
    res = _post_json(f"{opensearch_url.rstrip('/')}/{index_pattern}/_count?allow_no_indices=true&ignore_unavailable=true", body)
    return int(res.get("count", 0))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run baseline load test and measure ingestion KPIs")
    parser.add_argument("--mode", choices=["syslog", "api"], default="syslog")
    parser.add_argument("--count", type=int, default=500, help="Number of events to send")
    parser.add_argument("--rate", type=int, default=200, help="Target events per second")
    parser.add_argument("--opensearch-url", default="http://localhost:9200")
    parser.add_argument("--processor-url", default="http://localhost:8000")
    args = parser.parse_args()

    before_alerts = count_docs(args.opensearch_url, "network-alerts-*")
    before_incidents = count_docs(args.opensearch_url, "network-incidents-*")
    run_tag = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    print(f"[1/3] Starting load test: {args.count} events @ ~{args.rate} events/s via {args.mode}...")
    t0 = time.perf_counter()
    sent = 0
    batch_size = min(100, max(10, args.rate // 5))
    interval = batch_size / max(1, args.rate)

    while sent < args.count:
        cur = min(batch_size, args.count - sent)
        lines = [simulator.generate_mixed_event() for _ in range(cur)]
        if args.mode == "syslog":
            simulator.send_syslog_udp(lines, "127.0.0.1", 5514)
        else:
            simulator.send_via_api(lines, f"{args.processor_url.rstrip('/')}/api/alerts")
        sent += cur
        time.sleep(interval)

    send_elapsed = time.perf_counter() - t0
    print(f"[2/3] Sent {sent} events in {send_elapsed:.2f}s ({sent / send_elapsed:.1f} events/s). Waiting for indexing...")

    # Poll OpenSearch until all sent alerts land or timeout (max 15s)
    target = before_alerts + sent
    indexed_alerts = before_alerts
    deadline = time.perf_counter() + 15.0
    while time.perf_counter() < deadline:
        _post_json(f"{args.opensearch_url.rstrip('/')}/network-alerts-*/_refresh", {})
        indexed_alerts = count_docs(args.opensearch_url, "network-alerts-*")
        if indexed_alerts >= target:
            break
        time.sleep(0.5)

    total_elapsed = time.perf_counter() - t0
    _post_json(f"{args.opensearch_url.rstrip('/')}/network-incidents-*/_refresh", {})
    after_incidents = count_docs(args.opensearch_url, "network-incidents-*")

    new_alerts = indexed_alerts - before_alerts
    new_incidents = after_incidents - before_incidents
    unparsed = count_docs(args.opensearch_url, "network-alerts-*", {"term": {"category": "unparsed"}})
    total_alerts_all = indexed_alerts
    parse_rate = ((total_alerts_all - unparsed) / total_alerts_all * 100.0) if total_alerts_all else 0.0
    loss_rate = max(0.0, (sent - new_alerts) / sent * 100.0)
    health = _get_json(f"{args.processor_url.rstrip('/')}/health")

    print("\n=== BASELINE KPI REPORT ===")
    print(f"Run timestamp (UTC) : {run_tag}")
    print(f"Mode                : {args.mode}")
    print(f"Sent events         : {sent}")
    print(f"Indexed alerts      : {new_alerts} (loss: {loss_rate:.2f}%)")
    print(f"New/updated inc.    : {new_incidents} delta (total incidents in index: {after_incidents})")
    print(f"End-to-end time     : {total_elapsed:.2f}s (effective throughput: {new_alerts / total_elapsed:.1f} events/s)")
    print(f"Parse success rate  : {parse_rate:.2f}% (unparsed total: {unparsed})")
    print(f"Processor totals    : {health}")


if __name__ == "__main__":
    main()
