"""OpenSearch storage client, index template setup, and bulk ingestion."""

from datetime import datetime, timezone
import os
from typing import Any

from opensearchpy import OpenSearch, helpers

ALERTS_TEMPLATE = {
    "index_patterns": ["network-alerts-*"],
    "priority": 100,
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "event_id": {"type": "keyword"},
                "timestamp": {"type": "date"},
                "device_name": {"type": "keyword"},
                "device_type": {"type": "keyword"},
                "source_protocol": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "severity_raw": {"type": "integer"},
                "category": {"type": "keyword"},
                "event_code": {"type": "keyword"},
                "src_ip": {"type": "ip"},
                "dst_ip": {"type": "ip"},
                "src_port": {"type": "integer"},
                "dst_port": {"type": "integer"},
                "interface": {"type": "keyword"},
                "group_key": {"type": "keyword"},
                "message": {"type": "text"},
                "raw_log": {"type": "text"},
            }
        },
    },
}

INCIDENTS_TEMPLATE = {
    "index_patterns": ["network-incidents-*"],
    "priority": 100,
    "template": {
        "settings": {"number_of_shards": 1, "number_of_replicas": 0},
        "mappings": {
            "properties": {
                "incident_id": {"type": "keyword"},
                "group_key": {"type": "keyword"},
                "rule_name": {"type": "keyword"},
                "device_name": {"type": "keyword"},
                "device_type": {"type": "keyword"},
                "severity": {"type": "keyword"},
                "category": {"type": "keyword"},
                "status": {"type": "keyword"},
                "count": {"type": "integer"},
                "first_seen": {"type": "date"},
                "last_seen": {"type": "date"},
                "src_ip": {"type": "ip"},
                "interface": {"type": "keyword"},
                "summary": {"type": "text"},
            }
        },
    },
}


class OpenSearchStorage:
    """Thin wrapper around opensearch-py for template setup and bulk indexing."""

    def __init__(self, url: str | None = None) -> None:
        self.url = url or os.getenv("OPENSEARCH_URL", "http://opensearch-node:9200")
        self.client = OpenSearch(hosts=[self.url], use_ssl=False, verify_certs=False, timeout=15)
        self._templates_ensured = False

    def ensure_templates(self) -> None:
        self.client.indices.put_index_template(name="network-alerts-template", body=ALERTS_TEMPLATE)
        self.client.indices.put_index_template(name="network-incidents-template", body=INCIDENTS_TEMPLATE)
        self._templates_ensured = True

    @staticmethod
    def _month_suffix(iso_ts: str | None = None) -> str:
        if iso_ts:
            try:
                dt = datetime.fromisoformat(iso_ts.replace("Z", "+00:00"))
                return dt.strftime("%Y-%m")
            except ValueError:
                pass
        return datetime.now(timezone.utc).strftime("%Y-%m")

    def index_batch(self, alerts: list[dict[str, Any]], incidents: list[dict[str, Any]]) -> tuple[int, int]:
        """Bulk-index alerts and upsert correlated incidents into OpenSearch."""
        if not self._templates_ensured:
            self.ensure_templates()
        actions: list[dict[str, Any]] = []
        for alert in alerts:
            index_name = f"network-alerts-{self._month_suffix(alert.get('timestamp'))}"
            actions.append({
                "_op_type": "index",
                "_index": index_name,
                "_id": alert["event_id"],
                "_source": alert,
            })

        for inc in incidents:
            index_name = f"network-incidents-{self._month_suffix(inc.get('last_seen'))}"
            actions.append({
                "_op_type": "index",
                "_index": index_name,
                "_id": inc["incident_id"],
                "_source": inc,
            })

        if not actions:
            return 0, 0

        success_count, _ = helpers.bulk(self.client, actions, raise_on_error=False)
        return len(alerts), min(len(incidents), success_count)

    def ping(self) -> bool:
        return bool(self.client.ping())
