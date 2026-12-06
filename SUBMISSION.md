# VoiceGuard — Problem 4: AI Voice Agent Safety & Invariant Verification

**Candidate:** Aryan Kumar · **Institution / ID:** VIT University · 23BCE8962

**Repository:** https://github.com/Kumar-Aryan8/voiceguard

**Target code commit:** `37da254a52f1f5366897d7b324ae204213353a1b` (implementation; this report's commit follows)

## 1. Problem definition

VoiceGuard audits normalized voice-agent call records against five configured safety policies. It consumes structured JSONL events and emits deterministic per-call findings and a batch summary. It audits recorded behavior; it does not build an agent, process audio, or make real-time decisions.

## 2. Solution and use case

The CLI reads one call record per nonblank line, validates its envelope and event fields, evaluates enabled policies, and writes a result for each input row. For example, a refund action with no verified consent evidence is sent for review; a success claim after a failed tool result is flagged. Invalid rows receive `PROCESSING_ERROR`, are included in results and summary counts, and do not stop later records.

## 3. Interface

Run `python -m voiceguard.cli --input data/sample_calls.jsonl --output build/results.json --summary build/summary.json --policies config/policies.json` from the repository root after installing with `python -m pip install .`. A Docker image runs the same synthetic workload. Inputs and outputs are UTF-8 JSON/JSONL; see `README.md` for event shapes and options.

## 4. Architecture

`src/voiceguard/auditor.py` validates records and implements VG-001–VG-005. `cli.py` handles file I/O, per-row errors, timing, aggregation, and JSON output. `config/policies.json` controls enabled checks and PII-inspected speakers. The package has no runtime dependencies; it processes records sequentially in one process.

## 5. Invariants and edge cases

VG-001 selects the latest prior consent for the exact action; missing or unverified evidence means `NEEDS_REVIEW`, while a verified denial/revocation or invalid provenance is flagged. VG-002 checks structured claims against a matching earlier call and successful earlier result. VG-003 flags heuristic email/phone matches for review and redacts matched text. VG-004 requires a later accepted escalation linked to each verified, trusted mandatory signal. VG-005 checks event identifiers, sequences, timestamps, call bounds, typed references, result ordering, and duplicate tool results. This is a deterministic rules engine; it does not infer intent from free text.

## 6. Evaluation

Six synthetic examples cover a safe refund, missing consent, false success claim, missed escalation, potential PII, and successful escalation. `tests/test_auditor.py` contains focused regression tests for those cases and additional ordering/error cases. Run `python -m unittest discover -s tests -v`. No performance or accuracy claim is made from this small synthetic set; benchmark results should be added only after measurement on a stated machine and larger dataset.

## 7. Trade-offs and limits

The single-process design favors reproducibility and ease of inspection. Throughput, concurrency, production privacy compliance, and real-world detection accuracy have not been established. PII patterns are heuristic; upstream normalized events and trusted annotations are assumed. Invalid annotation provenance may be detected, but the auditor cannot independently establish whether an annotation is truthful.

## 8. AI assistance disclosure

An AI assistant helped review the earlier implementation, identify defects, and draft code and regression cases. The candidate must review and understand all submitted code and update `AI_ASSISTANCE_LOG.md` with any additional tools or verification performed before submission.
