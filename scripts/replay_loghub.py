"""Replay Loghub dataset files into the lab pipeline with IP/credential sanitization."""

import argparse
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
import time

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "processor"))
sys.path.insert(0, str(PROJECT_ROOT / "simulator"))

from app.sanitizer import sanitize_log  # noqa: E402
import simulator  # noqa: E402

DEFAULT_LOGHUB_FILE = PROJECT_ROOT / "data" / "loghub_openssh_sample.log"
DEFAULT_OUT_LOG = PROJECT_ROOT / "data" / "sim_logs" / "loghub_replay.log"
BSD_TS_PREFIX_RE = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+")


def prepare_line(line: str, anonymize: bool, live_ts: bool) -> str:
    cleaned = sanitize_log(line.strip(), anonymize_ips=anonymize)
    if live_ts:
        now_prefix = datetime.now(timezone.utc).strftime("%b %d %H:%M:%S ")
        if BSD_TS_PREFIX_RE.match(cleaned):
            cleaned = BSD_TS_PREFIX_RE.sub(now_prefix, cleaned, count=1)
        else:
            cleaned = f"{now_prefix}LOGHUB-HOST {cleaned}"
    return cleaned


def main() -> None:
    parser = argparse.ArgumentParser(description="Sanitize and replay Loghub logs into Fluent Bit / Processor")
    parser.add_argument("--file", type=Path, default=DEFAULT_LOGHUB_FILE, help="Path to Loghub .log file")
    parser.add_argument("--mode", choices=["file", "syslog", "api"], default="file")
    parser.add_argument("--limit", type=int, default=200, help="Max lines to replay (0 = all)")
    parser.add_argument("--no-anonymize", action="store_true", help="Disable IP anonymization")
    parser.add_argument("--keep-ts", action="store_true", help="Keep original historical timestamps instead of current UTC")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5514)
    parser.add_argument("--api-url", default="http://127.0.0.1:8000/api/alerts")
    args = parser.parse_args()

    if not args.file.exists():
        raise SystemExit(f"Loghub file not found: {args.file}")

    raw_lines = [ln for ln in args.file.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
    if args.limit > 0:
        raw_lines = raw_lines[: args.limit]

    prepared = [prepare_line(ln, anonymize=not args.no_anonymize, live_ts=not args.keep_ts) for ln in raw_lines]

    t0 = time.perf_counter()
    simulator.emit_batch(prepared, args.mode, args.host, args.port, DEFAULT_OUT_LOG, args.api_url)
    elapsed = time.perf_counter() - t0
    print(f"Replayed {len(prepared)} Loghub lines via {args.mode} in {elapsed:.2f}s (anonymize={not args.no_anonymize})")


if __name__ == "__main__":
    main()
