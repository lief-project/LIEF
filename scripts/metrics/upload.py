#!python
import sys
import os
import json
import time
import argparse
import urllib.error
import urllib.request
sys.path.insert(0, os.path.dirname(__file__))

from models import Metrics
from typing import Optional, Dict, Any, Tuple
from dataclasses import dataclass
from pathlib import Path
from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict

class VictoriaMetricsSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix='victoriametrics_')
    url: str
    db: str = "LIEF"

@dataclass
class Sample:
    labels: Dict[str, str]
    value: float

class Serialize:
    def __init__(self, metrics: Metrics,
                 platform: str, arch: str,
                 commit: Optional[str] = None,
                 machine: Optional[str] = None,
                 tags: list[Tuple[str, str]] = []):
        self.metrics = metrics
        self.platform = platform
        self.arch = arch
        self.commit = commit
        self.machine = machine
        self.tags = tags

    def _labels(self) -> Dict[str, str]:
        labels = {
            "arch": self.arch,
            "platform": self.platform,
        }
        if self.machine is not None:
            labels["machine"] = self.machine

        labels.update(self.tags)
        return labels

    def _commit_info(self, name: str, labels: Dict[str, str]) -> list[Sample]:
        if self.commit is None:
            return []
        commit_labels = {"__name__": f"{name}_commit_info", **labels, "commit": self.commit}
        return [Sample(commit_labels, 1)]

    def _serialize_metrics(self, name: str, metrics: BaseModel, **extra_labels: str) -> list[Sample]:
        fields: Dict[str, Any] = metrics.model_dump(
            exclude_none=True, exclude_unset=True
        )

        if len(fields) == 0:
            return []

        labels = {**self._labels(), **extra_labels}
        samples = [
            Sample({"__name__": f"{name}_{field}", **labels}, value)
            for field, value in fields.items()
        ]
        return samples + self._commit_info(name, labels)

    def serialize(self) -> list[Sample]:
        samples: list[Sample] = []
        if python := self.metrics.python:
            if unittest := python.unittest:
                samples += self._serialize_metrics("python_unittest", unittest)
            if native_library_info := python.native_library:
                samples += self._serialize_metrics("python_native_library", native_library_info)
            if import_cost := python.import_cost:
                samples += self._serialize_metrics("python_import", import_cost)

        if cpp := self.metrics.cpp:
            if unittest := cpp.unittest:
                samples += self._serialize_metrics("cpp_unittest", unittest)

            if memory := cpp.memory:
                samples += self._serialize_metrics("memory_consumption", memory)

            for component, counts in cpp.coverage.items():
                samples += self._serialize_metrics("native_coverage", counts, component=component)
        return samples

def to_jsonl(samples: list[Sample], db: str, timestamp_ms: int) -> bytes:
    lines = [
        json.dumps({
            "metric": {**sample.labels, "db": db},
            "values": [sample.value],
            "timestamps": [timestamp_ms],
        })
        for sample in samples
    ]
    return "\n".join(lines).encode()

def push_samples(settings: VictoriaMetricsSettings, samples: list[Sample]) -> None:
    timestamp_ms = time.time_ns() // 1_000_000
    request = urllib.request.Request(
        url=f"{settings.url.rstrip('/')}/api/v1/import",
        data=to_jsonl(samples, settings.db, timestamp_ms),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        urllib.request.urlopen(request, timeout=60).close()
    except urllib.error.HTTPError as error:
        reason = error.read().decode(errors="replace").strip()
        raise RuntimeError(f"{request.full_url}: HTTP {error.code}: {reason}") from error

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--file",
        metavar="FILE",
        type=Path,
        dest='metrics_file',
        required=True,
        nargs='+'
    )

    parser.add_argument(
        "--platform",
        metavar="PLATFORM",
        type=str,
        dest='metrics_platform',
        required=True
    )

    parser.add_argument(
        "--architecture",
        metavar="ARCHITECTURE",
        type=str,
        dest='metrics_architecture',
        required=True
    )

    parser.add_argument(
        "--commit",
        metavar="COMMIT",
        type=str,
        dest='metrics_commit',
        default=None
    )

    parser.add_argument(
        "--machine",
        metavar="MACHINE",
        type=str,
        dest='metrics_machine',
        default=None
    )

    parser.add_argument(
        "--tags",
        metavar="TAGS",
        type=str,
        dest='metrics_tags',
        required=False,
        nargs='*',
        default=[]
    )

    parser.add_argument(
        "--only-on-branch",
        nargs="+",
        metavar="BRANCH",
        help="Upload only when CI_COMMIT_BRANCH is one of these branches.",
    )

    args = parser.parse_args()

    if args.only_on_branch and os.getenv("CI_COMMIT_BRANCH") not in args.only_on_branch:
        print("Skipping metrics upload outside the reference branches")
        return 0

    files: list[Path] = args.metrics_file
    platform: str = args.metrics_platform
    arch: str = args.metrics_architecture
    commit: Optional[str] = args.metrics_commit
    machine: Optional[str] = args.metrics_machine
    arg_tags: list[str] = args.metrics_tags

    tags: list[Tuple[str, str]] = []
    for tag in arg_tags:
        k, v = tag.split('=')
        tags.append((k, v))

    settings = VictoriaMetricsSettings()
    samples: list[Sample] = []
    for file in files:
        metrics = Metrics.model_validate_json(file.read_bytes())
        samples += Serialize(metrics, platform, arch, commit, machine, tags).serialize()

    if len(samples) > 0:
        push_samples(settings, samples)

    files_str = ", ".join([f.as_posix() for f in files])
    print(f"#{len(samples)} samples pushed for {platform}-{arch} from {files_str} ({commit})")
    return 0

if __name__ == "__main__":
    sys.exit(main())
