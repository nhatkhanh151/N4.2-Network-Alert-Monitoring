"""Query OpenSearch and export summary network alert reports (CSV + HTML)."""

import argparse
import csv
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import urllib.request

DEFAULT_OPENSEARCH = "http://localhost:9200"
DEFAULT_OUT_DIR = Path(__file__).resolve().parent.parent / "reports"


def _post_json(url: str, body: dict) -> dict:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def fetch_summary(opensearch_url: str) -> tuple[dict, dict]:
    alerts_query = {
        "size": 0,
        "aggs": {
            "by_device_type": {"terms": {"field": "device_type", "size": 10}},
            "by_severity": {"terms": {"field": "severity", "size": 10}},
            "top_devices": {"terms": {"field": "device_name", "size": 10}},
            "top_events": {"terms": {"field": "event_code", "size": 10}},
            "unparsed": {"filter": {"term": {"category": "unparsed"}}},
        },
    }
    incidents_query = {
        "size": 25,
        "sort": [{"count": {"order": "desc"}}],
        "aggs": {
            "by_rule": {"terms": {"field": "rule_name", "size": 10}},
        },
    }
    base = opensearch_url.rstrip("/")
    params = "?allow_no_indices=true&ignore_unavailable=true"
    alerts_res = _post_json(f"{base}/network-alerts-*/_search{params}", alerts_query)
    incidents_res = _post_json(f"{base}/network-incidents-*/_search{params}", incidents_query)
    return alerts_res, incidents_res


def _buckets(res: dict, agg_name: str) -> list[dict]:
    return res.get("aggregations", {}).get(agg_name, {}).get("buckets", [])


def write_csv_report(out_path: Path, incidents_res: dict) -> None:
    hits = incidents_res.get("hits", {}).get("hits", [])
    with out_path.open("w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.writer(fh)
        writer.writerow(["incident_id", "rule_name", "device_name", "device_type", "severity", "count", "first_seen", "last_seen", "summary"])
        for h in hits:
            src = h.get("_source", {})
            writer.writerow([
                src.get("incident_id", ""),
                src.get("rule_name", ""),
                src.get("device_name", ""),
                src.get("device_type", ""),
                src.get("severity", ""),
                src.get("count", 0),
                src.get("first_seen", ""),
                src.get("last_seen", ""),
                src.get("summary", ""),
            ])


def write_html_report(out_path: Path, alerts_res: dict, incidents_res: dict) -> None:
    total_alerts = alerts_res.get("hits", {}).get("total", {}).get("value", 0)
    total_incidents = incidents_res.get("hits", {}).get("total", {}).get("value", 0)
    unparsed = alerts_res.get("aggregations", {}).get("unparsed", {}).get("doc_count", 0)
    parse_rate = ((total_alerts - unparsed) / total_alerts * 100.0) if total_alerts else 0.0
    dedup_ratio = ((1 - total_incidents / total_alerts) * 100.0) if total_alerts else 0.0

    def render_rows(buckets: list[dict]) -> str:
        if not buckets:
            return "<tr><td colspan='2'>Chưa có dữ liệu</td></tr>"
        return "".join(
            f"<tr><td>{html.escape(str(b['key']))}</td><td>{b['doc_count']}</td></tr>"
            for b in buckets
        )

    inc_rows = ""
    for h in incidents_res.get("hits", {}).get("hits", []):
        s = h.get("_source", {})
        inc_rows += (
            f"<tr><td>{html.escape(str(s.get('rule_name', '')))}</td>"
            f"<td>{html.escape(str(s.get('device_name', '')))}</td>"
            f"<td>{html.escape(str(s.get('severity', '')))}</td>"
            f"<td>{s.get('count', 0)}</td>"
            f"<td>{html.escape(str(s.get('last_seen', '')))}</td>"
            f"<td>{html.escape(str(s.get('summary', '')))}</td></tr>"
        )
    if not inc_rows:
        inc_rows = "<tr><td colspan='6'>Chưa có incident nào</td></tr>"

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    doc = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>Báo cáo tổng hợp cảnh báo mạng (N4.2)</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 32px; color: #1f2937; }}
    h1 {{ color: #0f172a; }}
    .kpi-grid {{ display: flex; gap: 16px; margin: 20px 0; flex-wrap: wrap; }}
    .kpi {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px 20px; min-width: 170px; }}
    .kpi .val {{ font-size: 24px; font-weight: bold; color: #0369a1; }}
    table {{ border-collapse: collapse; width: 100%; margin: 16px 0 28px; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; font-size: 14px; }}
    th {{ background: #e2e8f0; }}
    .cols {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 20px; }}
  </style>
</head>
<body>
  <h1>Báo cáo tổng hợp cảnh báo Router / Switch / Firewall</h1>
  <p>Thời điểm xuất: {generated_at}</p>
  <div class="kpi-grid">
    <div class="kpi"><div>Tổng số Log</div><div class="val">{total_alerts}</div></div>
    <div class="kpi"><div>Số Incident (đã gom)</div><div class="val">{total_incidents}</div></div>
    <div class="kpi"><div>Tỉ lệ Parse thành công</div><div class="val">{parse_rate:.1f}%</div></div>
    <div class="kpi"><div>Tỉ lệ giảm nhiễu</div><div class="val">{dedup_ratio:.1f}%</div></div>
  </div>
  <div class="cols">
    <div><h3>Theo loại thiết bị</h3><table><tr><th>Loại</th><th>Số lượng</th></tr>{render_rows(_buckets(alerts_res, "by_device_type"))}</table></div>
    <div><h3>Theo mức độ (Severity)</h3><table><tr><th>Mức độ</th><th>Số lượng</th></tr>{render_rows(_buckets(alerts_res, "by_severity"))}</table></div>
    <div><h3>Top thiết bị</h3><table><tr><th>Thiết bị</th><th>Số lượng</th></tr>{render_rows(_buckets(alerts_res, "top_devices"))}</table></div>
    <div><h3>Top mã sự kiện</h3><table><tr><th>Event Code</th><th>Số lượng</th></tr>{render_rows(_buckets(alerts_res, "top_events"))}</table></div>
  </div>
  <h2>Danh sách Incident ưu tiên (Top 25 theo count)</h2>
  <table>
    <tr><th>Luật</th><th>Thiết bị</th><th>Mức độ</th><th>Số lần lặp</th><th>Cập nhật cuối</th><th>Mô tả</th></tr>
    {inc_rows}
  </table>
</body>
</html>
"""
    out_path.write_text(doc, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Export OpenSearch alert summary report")
    parser.add_argument("--opensearch-url", default=DEFAULT_OPENSEARCH)
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = args.out_dir / f"incidents_report_{stamp}.csv"
    html_path = args.out_dir / f"summary_report_{stamp}.html"

    alerts_res, incidents_res = fetch_summary(args.opensearch_url)
    write_csv_report(csv_path, incidents_res)
    write_html_report(html_path, alerts_res, incidents_res)

    total_alerts = alerts_res.get("hits", {}).get("total", {}).get("value", 0)
    total_incidents = incidents_res.get("hits", {}).get("total", {}).get("value", 0)
    print(f"Total alerts: {total_alerts} | Total incidents: {total_incidents}")
    print(f"CSV saved : {csv_path}")
    print(f"HTML saved: {html_path}")


if __name__ == "__main__":
    main()
