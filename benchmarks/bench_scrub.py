"""Throughput benchmark for scrub on a realistic multi-megabyte log payload."""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scrub.engine import scrub_text


def run_benchmark() -> None:
    sample_block = (
        "2026-12-11T00:10:01Z INFO request from 10.42.0.15 user=alice@example.com "
        "path=/home/alice/service/api.py auth=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n"
        "2026-12-11T00:10:02Z WARN db=postgres://svc:PassWord123@10.42.0.99:5432/prod "
        "stripe_key=sk_live_" "51H8xYzAbCdEfGhIjKlMnOpQrStUvWxYz\n"
        "2026-12-11T00:10:03Z INFO healthcheck ok status=200 latency_ms=4\n"
    )
    payload = sample_block * 10_000  # 30,000 lines (~4.3 MB)
    size_mb = len(payload.encode("utf-8")) / (1024 * 1024)

    t0 = time.perf_counter()
    res = scrub_text(payload)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    throughput = size_mb / (elapsed_ms / 1000)

    print("=== scrub Benchmark Results (30,000 lines) ===")
    print(f"Input size       : {size_mb:.2f} MB")
    print(f"Elapsed time     : {elapsed_ms:.2f} ms")
    print(f"Throughput       : {throughput:.2f} MB/s")
    print(f"Total redactions : {res.total_redactions} ({len(res.findings)} unique)")


if __name__ == "__main__":
    run_benchmark()
