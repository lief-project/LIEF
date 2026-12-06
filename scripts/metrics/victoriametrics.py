"""Write timestamped samples to the VictoriaMetrics JSON line import API."""

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass
class Sample:
    labels: dict[str, str]
    value: float
    timestamp_ms: int | None = None


def to_jsonl(samples: list[Sample], db: str, timestamp_ms: int) -> bytes:
    lines = [
        json.dumps(
            {
                "metric": {**sample.labels, "db": db},
                "values": [sample.value],
                "timestamps": [
                    sample.timestamp_ms
                    if sample.timestamp_ms is not None
                    else timestamp_ms
                ],
            }
        )
        for sample in samples
    ]
    return "\n".join(lines).encode()


def write_samples(url: str, db: str, samples: list[Sample]) -> None:
    timestamp_ms = time.time_ns() // 1_000_000
    request = urllib.request.Request(
        url=f"{url.rstrip('/')}/api/v1/import",
        data=to_jsonl(samples, db, timestamp_ms),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(request, timeout=60).close()
    except urllib.error.HTTPError as error:
        reason = error.read().decode(errors="replace").strip()
        raise RuntimeError(
            f"{request.full_url}: HTTP {error.code}: {reason}"
        ) from error
