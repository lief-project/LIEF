#!python
import argparse
import json
import sys
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from models import Metrics
from models.cpp import Metrics as CppMetrics
from models.cpp.coverage import Metrics as CoverageMetrics


def component_nodes(report: dict) -> Iterator[tuple[str, dict]]:
    for directory, node in report["children"].items():
        if "children" not in node:
            yield ".", node
            continue

        for name, child in node["children"].items():
            component = f"{directory}/{name}" if "children" in child else directory
            yield component, child


def convert(report: dict) -> Metrics:
    totals: defaultdict[str, CoverageMetrics] = defaultdict(CoverageMetrics)
    for component, node in component_nodes(report):
        counts = totals[component]
        counts.lines_covered += node["linesCovered"]
        counts.lines_valid += node["linesTotal"]
    return Metrics(cpp=CppMetrics(coverage=totals))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Convert a grcov covdir report to native line counts per component."
    )
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    metrics = convert(json.loads(args.input.read_bytes()))
    args.output.write_text(metrics.model_dump_json(exclude_none=True))


if __name__ == "__main__":
    main()
