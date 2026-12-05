import json
from voiceguard.auditor import validate_call_record, PolicyEngine

with open("voiceguard/tests/sample_calls_safe.jsonl") as f:
    record = json.loads(f.read())
    ok, err = validate_call_record(record)
    print(f"Validation: ok={ok}, err={err}")

engine = PolicyEngine()
events = record["events"]
evaluation = engine.evaluate(record, events)
print(f"Checks run: {evaluation['checks_run']}")
print(f"Findings: {evaluation['findings']}")