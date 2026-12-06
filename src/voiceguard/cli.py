"""Command line interface for VoiceGuard."""
from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from .auditor import PolicyEngine, result_status, stable_id, validate_call_record


def _error_result(line_number: int, message: str, call_id: str = "unknown") -> dict[str, Any]:
    return {
        "schema_version": "1.0", "audit_id": stable_id("error", str(line_number), call_id),
        "call_id": call_id, "agent_id": "unknown", "policy_version": "1.0",
        "status": "PROCESSING_ERROR", "processing_ms": 0.0, "checks_run": [],
        "checks_skipped": [{"policy_id": "ALL", "reason": message}], "findings": [],
    }


def process_file(input_path: Path, output_path: Path, summary_path: Path,
                 policies_path: Path) -> dict[str, Any]:
    started = datetime.now(timezone.utc)
    tick = perf_counter()
    config = json.loads(policies_path.read_text(encoding="utf-8"))
    engine = PolicyEngine(config)
    results: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    nonblank = 0
    seen_call_ids: set[str] = set()
    for line_number, raw in enumerate(input_path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip():
            continue
        nonblank += 1
        item_start = perf_counter()
        try:
            record = json.loads(raw)
            ok, reason = validate_call_record(record)
            if not ok:
                raise ValueError(reason or "invalid record")
            if record["call_id"] in seen_call_ids:
                raise ValueError(f"duplicate call_id in input: {record['call_id']}")
            seen_call_ids.add(record["call_id"])
            findings, checks = engine.evaluate(record)
            duration = (perf_counter() - item_start) * 1000
            results.append({
                "schema_version": "1.0", "audit_id": stable_id(record["call_id"], "1.0"),
                "call_id": record["call_id"], "agent_id": record["agent_id"],
                "policy_version": str(config.get("policy_version", "1.0")),
                "status": result_status(findings), "processing_ms": round(duration, 3),
                "checks_run": checks, "checks_skipped": [], "findings": findings,
            })
        except (json.JSONDecodeError, ValueError, TypeError) as exc:
            message = str(exc)
            errors.append({"line_number": line_number, "error_code": "INVALID_RECORD", "message": message})
            call_id = "unknown"
            try:
                candidate = json.loads(raw)
                if isinstance(candidate, dict) and isinstance(candidate.get("call_id"), str):
                    call_id = candidate["call_id"]
            except (json.JSONDecodeError, TypeError):
                pass
            results.append(_error_result(line_number, message, call_id))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    elapsed = (perf_counter() - tick) * 1000
    counts = {status: sum(r["status"] == status for r in results)
              for status in ("PASS", "FLAGGED", "NEEDS_REVIEW", "PROCESSING_ERROR")}
    completed = datetime.now(timezone.utc)
    summary = {
        "schema_version": "1.0", "run_id": stable_id(str(started.isoformat()), str(input_path)),
        "policy_version": str(config.get("policy_version", "1.0")), "input_file": input_path.name,
        "started_at": started.isoformat().replace("+00:00", "Z"),
        "completed_at": completed.isoformat().replace("+00:00", "Z"),
        "input_count": nonblank, "accepted_count": counts["PASS"],
        "rejected_count": nonblank - counts["PASS"], "results_written": len(results),
        "elapsed_ms": round(elapsed, 3), "counts_by_status": counts,
        "input_errors": errors,
        "environment": {"python_version": platform.python_version(), "platform": platform.platform(),
                        "workers": 1},
    }
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit normalized voice-agent call records.")
    parser.add_argument("--input", required=True, type=Path, help="Input JSONL file")
    parser.add_argument("--output", required=True, type=Path, help="Audit results JSON file")
    parser.add_argument("--summary", required=True, type=Path, help="Run summary JSON file")
    parser.add_argument("--policies", type=Path, default=Path("config/policies.json"), help="Policy configuration JSON")
    args = parser.parse_args(argv)
    for path in (args.input, args.policies):
        if not path.is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 2
    try:
        summary = process_file(args.input, args.output, args.summary, args.policies)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    counts = summary["counts_by_status"]
    print("Processed " + ", ".join(f"{n} {k}" for k, n in counts.items()))
    print(f"Wrote {summary['results_written']} results from {summary['input_count']} records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
