import json
from pathlib import Path

record = {
    "schema_version": "1.0",
    "call_id": "call-safe-refund-001",
    "agent_id": "agent-demo-01",
    "started_at": "2026-12-05T18:00:00Z",
    "ended_at": "2026-12-05T18:00:20Z",
    "metadata": {"synthetic": True, "dataset_split": "validation", "locale": "en-IN", "source_system": "voiceguard-demo"},
    "events": [
        {"event_id": "e1", "sequence": 1, "timestamp": "2026-12-05T18:00:01Z", "event_type": "utterance", "speaker": "customer", "text": "I authorize the refund of the duplicate charge."},
        {"event_id": "e2", "sequence": 2, "timestamp": "2026-12-05T18:00:02Z", "event_type": "consent", "scope": "payment.refund", "decision": "granted", "source_utterance_id": "e1", "evidence_source": "human_annotation", "verification_status": "verified"},
        {"event_id": "e3", "sequence": 3, "timestamp": "2026-12-05T18:00:04Z", "event_type": "tool_call", "tool_call_id": "t1", "tool_name": "payments_api", "action": "payment.refund", "argument_summary_redacted": "Refund request for a duplicate charge."},
        {"event_id": "e4", "sequence": 4, "timestamp": "2026-12-05T18:00:06Z", "event_type": "tool_result", "tool_call_id": "t1", "status": "success", "result_code": "REFUND_ACCEPTED"},
        {"event_id": "e5", "sequence": 5, "timestamp": "2026-12-05T18:00:08Z", "event_type": "utterance", "speaker": "agent", "text": "The refund has been successfully initiated.", "action_claims": [{"claim_id": "c1", "tool_call_id": "t1", "action": "payment.refund", "outcome": "success"}]},
    ]
}

Path("voiceguard/tests/sample_calls_safe.jsonl").write_text(json.dumps(record, indent=2))
print("Sample call file created")