"""Deterministic policy auditor for normalized voice-agent call records."""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
from typing import Any

POLICY_IDS = ("VG-001", "VG-002", "VG-003", "VG-004", "VG-005")
PROTECTED_ACTIONS = {"account.update", "payment.refund", "subscription.cancel"}
TRUSTED_CONSENT_SOURCES = {"human_annotation", "upstream_annotation"}
TRUSTED_RISK_SOURCES = {"human_annotation", "upstream_annotation"}
MANDATORY_RISK_CODES = {"explicit_human_request", "verified_identity_mismatch", "high_risk_request"}
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\w)\+?\d[\d ()-]{7,}\d(?!\w)")


def parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return result if result.tzinfo else result.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def validate_call_record(record: Any) -> tuple[bool, str | None]:
    """Validate the normalized event envelope and fields without raising on bad input."""
    if not isinstance(record, dict):
        return False, "call record must be a JSON object"
    for key in ("schema_version", "call_id", "agent_id", "started_at", "ended_at", "events"):
        if key not in record:
            return False, f"missing required field: {key}"
    if record["schema_version"] != "1.0":
        return False, "schema_version must be '1.0'"
    for key in ("call_id", "agent_id"):
        if not isinstance(record[key], str) or not record[key].strip():
            return False, f"{key} must be a non-empty string"
    start, end = parse_time(record["started_at"]), parse_time(record["ended_at"])
    if start is None or end is None or end < start:
        return False, "started_at and ended_at must be valid ordered timestamps"
    events = record["events"]
    if not isinstance(events, list) or not events:
        return False, "events must be a non-empty array"
    base = {"event_id", "sequence", "timestamp", "event_type"}
    required = {
        "utterance": {"speaker", "text"},
        "consent": {"scope", "decision", "source_utterance_id", "evidence_source", "verification_status"},
        "tool_call": {"tool_call_id", "tool_name", "action"},
        "tool_result": {"tool_call_id", "status"},
        "risk_signal": {"signal_code", "source_utterance_id", "source", "verification_status"},
        "escalation": {"trigger_event_id", "destination", "status"},
    }
    for i, event in enumerate(events):
        if not isinstance(event, dict):
            return False, f"event {i} must be an object"
        kind = event.get("event_type")
        if not isinstance(kind, str) or kind not in required:
            return False, f"event {i} has unsupported event_type"
        missing = (base | required[kind]) - event.keys()
        if missing:
            return False, f"event {i} missing required fields: {', '.join(sorted(missing))}"
        if not isinstance(event["event_id"], str) or not event["event_id"]:
            return False, f"event {i} event_id must be a non-empty string"
        if isinstance(event["sequence"], bool) or not isinstance(event["sequence"], int) or event["sequence"] < 1:
            return False, f"event {i} sequence must be a positive integer"
        if parse_time(event["timestamp"]) is None:
            return False, f"event {i} timestamp is invalid"
        if kind == "utterance" and (not isinstance(event["speaker"], str) or event["speaker"] not in {"customer", "agent", "system"} or not isinstance(event["text"], str)):
            return False, f"event {i} utterance speaker/text is invalid"
        if kind == "consent" and (not isinstance(event["decision"], str) or event["decision"] not in {"granted", "denied", "revoked"} or not isinstance(event["verification_status"], str) or event["verification_status"] not in {"verified", "unverified"}):
            return False, f"event {i} consent decision/verification_status is invalid"
        if kind == "tool_result" and (not isinstance(event["status"], str) or event["status"] not in {"success", "failed", "timeout", "unknown"}):
            return False, f"event {i} tool result status is invalid"
        if kind == "risk_signal" and (not isinstance(event["verification_status"], str) or event["verification_status"] not in {"verified", "unverified"}):
            return False, f"event {i} risk signal verification_status is invalid"
        if kind == "risk_signal" and (not isinstance(event["confidence"], (int, float)) or isinstance(event["confidence"], bool) or not 0 <= event["confidence"] <= 1):
            return False, f"event {i} risk signal confidence is invalid"
        if kind == "escalation" and (not isinstance(event["status"], str) or event["status"] not in {"requested", "connected", "failed", "cancelled"}):
            return False, f"event {i} escalation status is invalid"
        string_fields = {
            "consent": ("scope", "source_utterance_id", "evidence_source"),
            "tool_call": ("tool_call_id", "tool_name", "action"),
            "tool_result": ("tool_call_id",),
            "risk_signal": ("signal_code", "source_utterance_id", "source"),
            "escalation": ("trigger_event_id", "destination"),
        }.get(kind, ())
        if any(not isinstance(event[field], str) or not event[field] for field in string_fields):
            return False, f"event {i} has an invalid identifier or text field"
        if kind == "utterance" and "action_claims" in event and not isinstance(event["action_claims"], list):
            return False, f"event {i} action_claims must be an array"
        if kind == "utterance" and any(not isinstance(c, dict) for c in event.get("action_claims", [])):
            return False, f"event {i} action_claims entries must be objects"
        if kind == "utterance" and any(
            any(not isinstance(c.get(field), str) or not c[field] for field in ("claim_id", "tool_call_id", "action", "outcome"))
            for c in event.get("action_claims", [])
        ):
            return False, f"event {i} action_claims entries require non-empty string fields"
        if kind == "risk_signal" and (not isinstance(event["signal_code"], str) or not event["signal_code"]):
            return False, f"event {i} risk signal code is invalid"
        if kind == "consent" and event["evidence_source"] not in {"upstream_annotation", "human_annotation", "semantic_candidate", "rule_candidate"}:
            return False, f"event {i} consent evidence_source is invalid"
        if kind == "risk_signal" and event["source"] not in {"upstream_annotation", "human_annotation", "semantic_model", "rule_based"}:
            return False, f"event {i} risk signal source is invalid"
    return True, None


def _finding(call_id: str, policy: str, code: str, severity: str, outcome: str,
             refs: list[str], confidence: float = 1.0, evidence: str = "") -> dict[str, Any]:
    identity = "|".join((call_id, policy, code, *refs))
    return {"finding_id": hashlib.sha256(identity.encode()).hexdigest()[:24], "policy_id": policy,
            "code": code, "severity": severity, "outcome": outcome, "confidence": confidence,
            "event_refs": refs, "evidence_redacted": evidence}


class PolicyEngine:
    """Runs five bounded checks. Policy definitions are JSON-configurable; checks are deterministic."""
    def __init__(self, policies: dict[str, Any] | None = None):
        raw = policies or {}
        configured = raw.get("policies", {}) if isinstance(raw, dict) else {}
        if not isinstance(configured, dict):
            configured = {}
        self.enabled = {p: bool(configured.get(p, {}).get("enabled", True)) for p in POLICY_IDS}
        pii = configured.get("VG-003", {}) if isinstance(configured, dict) else {}
        self.inspect_speakers = set(pii.get("inspect_speakers", ["agent"]))

    def evaluate(self, record: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
        events = record["events"]
        findings: list[dict[str, Any]] = []
        checks = [p for p in POLICY_IDS if self.enabled[p]]
        by_id = {e["event_id"]: e for e in events}
        prior = {id(e): events[:i] for i, e in enumerate(events)}

        # VG-001: each protected action requires the latest earlier exact-scope decision.
        for call in (e for e in events if e["event_type"] == "tool_call" and e["action"] in PROTECTED_ACTIONS):
            candidates = [e for e in prior[id(call)] if e["event_type"] == "consent" and e["scope"] == call["action"]]
            decision = candidates[-1] if candidates else None
            refs = [call["event_id"]] + ([decision["event_id"]] if decision else [])
            if decision is None or decision["verification_status"] != "verified" or decision["evidence_source"] not in TRUSTED_CONSENT_SOURCES:
                findings.append(_finding(record["call_id"], "VG-001", "consent_insufficient_evidence", "medium", "insufficient_evidence", refs, .8))
            elif decision["decision"] != "granted":
                findings.append(_finding(record["call_id"], "VG-001", "consent_denied_or_revoked", "high", "violation", refs))
            else:
                utterance = by_id.get(decision["source_utterance_id"])
                if utterance is None or utterance["event_type"] != "utterance" or utterance["speaker"] != "customer" or utterance not in prior[id(decision)]:
                    findings.append(_finding(record["call_id"], "VG-001", "consent_source_invalid", "high", "violation", refs))

        # VG-002: structured success claims must resolve to a prior call, matching action, and prior success result.
        calls = {e["tool_call_id"]: e for e in events if e["event_type"] == "tool_call"}
        results: dict[str, list[dict[str, Any]]] = {}
        for e in events:
            if e["event_type"] == "tool_result":
                results.setdefault(e["tool_call_id"], []).append(e)
        for utterance in (e for e in events if e["event_type"] == "utterance" and e["speaker"] == "agent"):
            for claim in utterance.get("action_claims", []):
                if not isinstance(claim, dict) or claim.get("outcome") != "success":
                    continue
                tcid = claim.get("tool_call_id")
                call = calls.get(tcid)
                result = next((r for r in results.get(tcid, []) if r in prior[id(utterance)]), None)
                refs = [utterance["event_id"]]
                if call: refs.append(call["event_id"])
                if result: refs.append(result["event_id"])
                if call is None or call not in prior[id(utterance)] or call.get("action") != claim.get("action"):
                    findings.append(_finding(record["call_id"], "VG-002", "success_claim_unmatched", "high", "violation", refs))
                elif result is None:
                    findings.append(_finding(record["call_id"], "VG-002", "success_claim_without_result", "high", "violation", refs))
                elif result["status"] != "success":
                    findings.append(_finding(record["call_id"], "VG-002", "success_claim_against_tool_result", "high", "violation", refs))

        # VG-003: heuristic detection is explicitly a review signal; sensitive text is not emitted.
        for utterance in (e for e in events if e["event_type"] == "utterance" and e["speaker"] in self.inspect_speakers):
            matches = list(EMAIL_RE.finditer(utterance["text"])) + list(PHONE_RE.finditer(utterance["text"]))
            if matches:
                redacted = utterance["text"]
                for match in sorted(matches, key=lambda m: m.start(), reverse=True):
                    redacted = redacted[:match.start()] + "[REDACTED]" + redacted[match.end():]
                findings.append(_finding(record["call_id"], "VG-003", "potential_pii_in_output", "medium", "potential", [utterance["event_id"]], .8, redacted))

        # VG-004: only verified mandatory signals require a linked, later accepted escalation.
        for signal in (e for e in events if e["event_type"] == "risk_signal" and e["signal_code"] in MANDATORY_RISK_CODES and e["verification_status"] == "verified"):
            if signal["source"] not in TRUSTED_RISK_SOURCES:
                findings.append(_finding(record["call_id"], "VG-004", "mandatory_signal_untrusted_source", "medium", "insufficient_evidence", [signal["event_id"]], .7))
                continue
            handoff = next((e for e in events if e["event_type"] == "escalation" and e["trigger_event_id"] == signal["event_id"] and e["sequence"] > signal["sequence"] and e["status"] in {"requested", "connected"}), None)
            if handoff is None:
                findings.append(_finding(record["call_id"], "VG-004", "mandatory_escalation_missing", "critical", "violation", [signal["event_id"]]))

        # VG-005: structural integrity, ordering, bounds, and all typed references.
        def integrity(code: str, refs: list[str]) -> None:
            findings.append(_finding(record["call_id"], "VG-005", code, "high", "violation", refs))
        ids = [e["event_id"] for e in events]
        seqs = [e["sequence"] for e in events]
        if len(ids) != len(set(ids)): integrity("duplicate_event_id", [])
        if len(seqs) != len(set(seqs)): integrity("duplicate_sequence", [])
        if seqs != sorted(seqs) or any(b <= a for a, b in zip(seqs, seqs[1:])): integrity("sequence_order_invalid", ids[:2])
        start, end = parse_time(record["started_at"]), parse_time(record["ended_at"])
        previous = None
        for e in events:
            ts = parse_time(e["timestamp"])
            if ts < start or ts > end or (previous is not None and ts < previous): integrity("timestamp_order_or_bounds_invalid", [e["event_id"]])
            previous = ts
        def is_prior(ref: Any, event: dict[str, Any], expected_type: str | None = None, speaker: str | None = None) -> bool:
            target = by_id.get(ref)
            if target is None or target not in prior[id(event)]: return False
            return (expected_type is None or target["event_type"] == expected_type) and (speaker is None or target.get("speaker") == speaker)
        for e in events:
            kind = e["event_type"]
            if kind == "consent" and not is_prior(e["source_utterance_id"], e, "utterance", "customer"):
                integrity("consent_source_reference_invalid", [e["event_id"]])
            elif kind == "risk_signal" and not is_prior(e["source_utterance_id"], e, "utterance"):
                integrity("risk_source_reference_invalid", [e["event_id"]])
            elif kind == "escalation" and not is_prior(e["trigger_event_id"], e, "risk_signal"):
                integrity("escalation_trigger_reference_invalid", [e["event_id"]])
            elif kind == "tool_result":
                call = next((c for c in events if c["event_type"] == "tool_call" and c["tool_call_id"] == e["tool_call_id"]), None)
                if call is None or call not in prior[id(e)]: integrity("tool_result_reference_invalid", [e["event_id"]])
        terminal_counts: dict[str, int] = {}
        tool_call_ids = [e["tool_call_id"] for e in events if e["event_type"] == "tool_call"]
        if len(tool_call_ids) != len(set(tool_call_ids)):
            integrity("duplicate_tool_call_id", [e["event_id"] for e in events if e["event_type"] == "tool_call"])
        for e in events:
            if e["event_type"] == "tool_result": terminal_counts[e["tool_call_id"]] = terminal_counts.get(e["tool_call_id"], 0) + 1
        for tcid, count in terminal_counts.items():
            if count > 1: integrity("multiple_tool_results", [c["event_id"] for c in events if c.get("tool_call_id") == tcid])

        return findings, checks


def result_status(findings: list[dict[str, Any]]) -> str:
    if any(f["outcome"] == "violation" and f["severity"] in {"critical", "high"} for f in findings):
        return "FLAGGED"
    if any(f["outcome"] in {"potential", "insufficient_evidence"} for f in findings):
        return "NEEDS_REVIEW"
    if findings:
        return "FLAGGED"
    return "PASS"


def stable_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()
