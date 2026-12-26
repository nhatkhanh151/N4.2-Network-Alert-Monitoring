"""FastAPI ingestion service connecting Fluent Bit / API clients to OpenSearch."""

from contextlib import asynccontextmanager
import logging
import time
from typing import Any

from fastapi import Body, FastAPI, HTTPException

from app.correlator import AlertCorrelator
from app.parser import normalize_api_alert, parse_raw_log
from app.storage import OpenSearchStorage

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("processor")

storage = OpenSearchStorage()
correlator = AlertCorrelator()
stats = {"alerts_received": 0, "incidents_upserted": 0}


@asynccontextmanager
async def lifespan(_: FastAPI):
    for attempt in range(1, 11):
        try:
            if storage.ping():
                storage.ensure_templates()
                logger.info("Connected to OpenSearch and ensured index templates.")
                break
        except Exception as exc:
            logger.warning("Waiting for OpenSearch (attempt %s/10): %s", attempt, exc)
        time.sleep(2)
    yield


app = FastAPI(title="Network Alert Processor", version="1.0.0", lifespan=lifespan)


def _extract_raw_text(record: dict[str, Any]) -> tuple[str, str]:
    if "raw_log" in record:
        return str(record["raw_log"]), "syslog"
    if "log" in record:
        return str(record["log"]), "file"
    if "message" in record:
        return str(record["message"]), str(record.get("source_protocol", "syslog"))
    return str(record), "syslog"


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "opensearch_reachable": storage.ping(),
        **stats,
    }


@app.post("/ingest")
def ingest_from_collector(payload: list[dict[str, Any]] | dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Receive JSON log batches pushed by Fluent Bit HTTP output."""
    records = payload if isinstance(payload, list) else [payload]
    alerts = []
    for rec in records:
        raw_text, proto = _extract_raw_text(rec)
        if raw_text.strip():
            alerts.append(parse_raw_log(raw_text, source_protocol=proto))

    if not alerts:
        return {"ingested": 0, "incidents_upserted": 0}

    incidents = correlator.process_alerts(alerts)
    try:
        storage.index_batch(alerts, incidents)
    except Exception as exc:
        logger.exception("Failed to bulk index batch")
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    stats["alerts_received"] += len(alerts)
    stats["incidents_upserted"] += len(incidents)
    return {"ingested": len(alerts), "incidents_upserted": len(incidents)}


@app.post("/api/alerts")
def ingest_from_api(payload: list[dict[str, Any]] | dict[str, Any] = Body(...)) -> dict[str, Any]:
    """Receive structured or raw alerts directly via simulated REST API."""
    records = payload if isinstance(payload, list) else [payload]
    alerts = [normalize_api_alert(rec) for rec in records]
    incidents = correlator.process_alerts(alerts)
    try:
        storage.index_batch(alerts, incidents)
    except Exception as exc:
        logger.exception("Failed to bulk index API alerts")
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    stats["alerts_received"] += len(alerts)
    stats["incidents_upserted"] += len(incidents)
    return {"ingested": len(alerts), "incidents_upserted": len(incidents)}
