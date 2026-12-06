"""Repeat the synthetic workload at 1x and 10x and report end-to-end batch metrics."""
from __future__ import annotations

import copy
import json
import platform
import statistics
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from voiceguard.cli import process_file

SAMPLES = ROOT / "data" / "sample_calls.jsonl"
POLICIES = ROOT / "config" / "policies.json"


def percentile(values: list[float], pct: float) -> float:
    values = sorted(values)
    if len(values) == 1:
        return values[0]
    position = (len(values) - 1) * pct
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    fraction = position - lower
    return values[lower] + (values[upper] - values[lower]) * fraction


def measure(multiplier: int, repeats: int = 1000, warmups: int = 20) -> dict:
    base = [json.loads(line) for line in SAMPLES.read_text(encoding="utf-8").splitlines() if line.strip()]
    records = []
    for copy_id in range(multiplier):
        for record in base:
            clone = copy.deepcopy(record)
            clone["call_id"] = f"{record['call_id']}-b{copy_id:05d}"
            records.append(clone)
    with tempfile.TemporaryDirectory(prefix="voiceguard-bench-") as temp:
        folder = Path(temp)
        source, result, summary, policy = folder / "calls.jsonl", folder / "results.json", folder / "summary.json", POLICIES
        source.write_text("\n".join(json.dumps(r, separators=(",", ":")) for r in records) + "\n", encoding="utf-8")
        for _ in range(warmups):
            process_file(source, result, summary, policy)
        latencies = [process_file(source, result, summary, policy)["elapsed_ms"] for _ in range(repeats)]
    median = statistics.median(latencies)
    return {
        "records_per_run": len(records), "warmup_runs": warmups, "measured_runs": repeats,
        "batch_latency_ms": {"p50": round(percentile(latencies, .50), 3),
                             "p95": round(percentile(latencies, .95), 3),
                             "p99": round(percentile(latencies, .99), 3)},
        "median_records_per_second": round(len(records) / (median / 1000), 1),
    }


def main() -> None:
    print(json.dumps({
        "dataset": "six synthetic JSONL records from data/sample_calls.jsonl; 10x is repeated copies with unique call IDs",
        "runtime": {"python": platform.python_version(), "platform": platform.platform(), "processor": platform.processor(), "logical_cpus": __import__("os").cpu_count()},
        "method": "20 warm-up batches then 1000 measured process_file batches per size; includes input read/JSON parse, validation, policies, and results JSON writing; excludes summary serialization and temp-file setup",
        "results": {"1x": measure(1), "10x": measure(10)},
        "limitations": "Small synthetic microbenchmark; repeated examples do not represent production data distribution or prove real-world accuracy.",
    }, indent=2))


if __name__ == "__main__":
    main()
