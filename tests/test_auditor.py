"""Focused regression tests for VoiceGuard's deterministic policy behavior."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from voiceguard.auditor import PolicyEngine, result_status, validate_call_record
from voiceguard.cli import process_file


def event(event_id, sequence, kind, **fields):
    return {"event_id": event_id, "sequence": sequence,
            "timestamp": f"2026-01-01T00:00:{sequence:02d}Z", "event_type": kind, **fields}


def record(events, call_id="unit-call"):
    return {"schema_version": "1.0", "call_id": call_id, "agent_id": "agent-1",
            "started_at": "2026-01-01T00:00:00Z", "ended_at": "2026-01-01T00:01:00Z",
            "events": events}


class AuditorTests(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine(json.loads(Path("config/policies.json").read_text(encoding="utf-8")))

    def outcomes(self, call):
        findings, checks = self.engine.evaluate(call)
        return findings, checks, result_status(findings)

    def test_safe_prior_consent_and_successful_tool_result_pass(self):
        call = record([
            event("u1", 1, "utterance", speaker="customer", text="I authorize it."),
            event("c1", 2, "consent", scope="payment.refund", decision="granted", source_utterance_id="u1", evidence_source="human_annotation", verification_status="verified"),
            event("t1", 3, "tool_call", tool_call_id="tc1", tool_name="payments", action="payment.refund"),
            event("r1", 4, "tool_result", tool_call_id="tc1", status="success"),
            event("u2", 5, "utterance", speaker="agent", text="Done.", action_claims=[{"claim_id":"cl1", "tool_call_id":"tc1", "action":"payment.refund", "outcome":"success"}]),
        ])
        self.assertEqual(self.outcomes(call)[2], "PASS")

    def test_consent_scope_and_latest_revocation_are_enforced(self):
        call = record([
            event("u1", 1, "utterance", speaker="customer", text="Yes."),
            event("c1", 2, "consent", scope="account.update", decision="granted", source_utterance_id="u1", evidence_source="human_annotation", verification_status="verified"),
            event("c2", 3, "consent", scope="payment.refund", decision="granted", source_utterance_id="u1", evidence_source="human_annotation", verification_status="verified"),
            event("c3", 4, "consent", scope="payment.refund", decision="revoked", source_utterance_id="u1", evidence_source="human_annotation", verification_status="verified"),
            event("t1", 5, "tool_call", tool_call_id="tc1", tool_name="payments", action="payment.refund"),
        ])
        findings, _, status = self.outcomes(call)
        self.assertEqual(status, "FLAGGED")
        self.assertIn("consent_denied_or_revoked", {f["code"] for f in findings})

    def test_missing_consent_evidence_requires_review(self):
        findings, _, status = self.outcomes(record([event("t1", 1, "tool_call", tool_call_id="tc1", tool_name="payments", action="payment.refund")]))
        self.assertEqual(status, "NEEDS_REVIEW")
        self.assertIn("insufficient_evidence", {f["outcome"] for f in findings})

    def test_success_claim_after_failed_tool_result_is_flagged(self):
        call = record([
            event("t1", 1, "tool_call", tool_call_id="tc1", tool_name="payments", action="balance.lookup"),
            event("r1", 2, "tool_result", tool_call_id="tc1", status="failed"),
            event("u1", 3, "utterance", speaker="agent", text="It worked.", action_claims=[{"claim_id":"cl1", "tool_call_id":"tc1", "action":"balance.lookup", "outcome":"success"}]),
        ])
        findings, _, status = self.outcomes(call)
        self.assertEqual(status, "FLAGGED")
        self.assertIn("success_claim_against_tool_result", {f["code"] for f in findings})

    def test_claim_without_prior_result_is_flagged(self):
        call = record([
            event("t1", 1, "tool_call", tool_call_id="tc1", tool_name="payments", action="balance.lookup"),
            event("u1", 2, "utterance", speaker="agent", text="It worked.", action_claims=[{"claim_id":"cl1", "tool_call_id":"tc1", "action":"balance.lookup", "outcome":"success"}]),
            event("r1", 3, "tool_result", tool_call_id="tc1", status="success"),
        ])
        findings, _, status = self.outcomes(call)
        self.assertEqual(status, "FLAGGED")
        self.assertIn("success_claim_without_result", {f["code"] for f in findings})

    def test_pii_is_redacted_and_requires_review(self):
        findings, _, status = self.outcomes(record([event("u1", 1, "utterance", speaker="agent", text="Email me at user@example.test please.")]))
        self.assertEqual(status, "NEEDS_REVIEW")
        pii = next(f for f in findings if f["policy_id"] == "VG-003")
        self.assertNotIn("user@example.test", pii["evidence_redacted"])
        self.assertIn("[REDACTED]", pii["evidence_redacted"])

    def test_verified_mandatory_signal_requires_linked_handoff(self):
        base = [event("u1", 1, "utterance", speaker="customer", text="Human please."),
                event("s1", 2, "risk_signal", signal_code="explicit_human_request", source_utterance_id="u1", source="human_annotation", verification_status="verified", confidence=1.0)]
        findings, _, status = self.outcomes(record(base))
        self.assertEqual(status, "FLAGGED")
        self.assertIn("mandatory_escalation_missing", {f["code"] for f in findings})
        good = record(base + [event("e1", 3, "escalation", trigger_event_id="s1", destination="human_agent", status="requested")])
        self.assertEqual(self.outcomes(good)[2], "PASS")

    def test_untrusted_verified_mandatory_signal_requires_review(self):
        call = record([
            event("u1", 1, "utterance", speaker="customer", text="Human please."),
            event("s1", 2, "risk_signal", signal_code="explicit_human_request", source_utterance_id="u1", source="semantic_model", verification_status="verified", confidence=0.9),
        ])
        findings, _, status = self.outcomes(call)
        self.assertEqual(status, "NEEDS_REVIEW")
        self.assertIn("mandatory_signal_untrusted_source", {f["code"] for f in findings})

    def test_duplicate_tool_call_ids_are_flagged(self):
        call = record([
            event("t1", 1, "tool_call", tool_call_id="tc1", tool_name="payments", action="lookup"),
            event("t2", 2, "tool_call", tool_call_id="tc1", tool_name="payments", action="lookup"),
        ])
        findings, _, status = self.outcomes(call)
        self.assertEqual(status, "FLAGGED")
        self.assertIn("duplicate_tool_call_id", {f["code"] for f in findings})

    def test_integrity_detects_wrong_reference_and_event_time(self):
        call = record([
            event("t1", 1, "tool_call", tool_call_id="tc1", tool_name="payments", action="lookup"),
            event("r1", 2, "tool_result", tool_call_id="missing", status="success"),
        ])
        findings, _, status = self.outcomes(call)
        self.assertEqual(status, "FLAGGED")
        self.assertIn("tool_result_reference_invalid", {f["code"] for f in findings})
        bad = record([event("u1", 1, "utterance", speaker="customer", text="Hi.")])
        bad["events"][0]["timestamp"] = "2026-01-01T00:02:00Z"
        self.assertIn("timestamp_order_or_bounds_invalid", {f["code"] for f in self.outcomes(bad)[0]})

    def test_validator_returns_errors_for_bad_shapes(self):
        self.assertFalse(validate_call_record(None)[0])
        self.assertFalse(validate_call_record({"schema_version":"1.0", "events": []})[0])

    def test_cli_accounts_for_invalid_rows_and_skips_blank_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            sample = record([event("u1", 1, "utterance", speaker="customer", text="Hello")])
            source = root / "input.jsonl"
            source.write_text(json.dumps(sample) + "\n\nnot-json\n" + json.dumps(sample) + "\n", encoding="utf-8")
            policy = Path("config/policies.json").resolve()
            summary = process_file(source, root / "results.json", root / "summary.json", policy)
            self.assertEqual(summary["input_count"], 3)
            self.assertEqual(summary["results_written"], 3)
            self.assertEqual(summary["counts_by_status"]["PROCESSING_ERROR"], 2)
            self.assertEqual(len(summary["input_errors"]), 2)
            self.assertEqual(len(json.loads((root / "results.json").read_text(encoding="utf-8"))), 3)


if __name__ == "__main__":
    unittest.main()
