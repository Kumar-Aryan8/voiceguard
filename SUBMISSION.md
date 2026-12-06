# Problem 4 — AI Voice Agent Safety & Invariant Verification

**Candidate Name:** Aryan Kumar

**Institution & Roll Identifier:** VIT University | 23BCE8962

**GitHub Repository Link:** https://github.com/Kumar-Aryan8/voiceguard

**Target Commit Hash:** Set to the frozen implementation commit SHA when submitting.

## 1. Problem Definition

VoiceGuard audits normalized voice-agent call records against five deterministic safety policies. It consumes structured JSONL events and emits per-call findings and a batch summary. It audits recorded behavior; it does not build an agent, process audio, or make real-time decisions.

## 2. Solution Approach with Use Case

The one-command routine builds a pinned container, reads sample calls, validates each record, runs enabled policies, and writes results and a run summary. A refund tool call without verified prior consent goes to review; an agent success claim after a failed tool result is flagged. Invalid rows receive `PROCESSING_ERROR` while later records continue. The trade-off is an interpretable deterministic rule engine over semantic language understanding.

## 3. User Interface Design

The v1 interface is a batch CLI. Run `run.bat` on Windows with Docker Desktop available; it builds and executes the six-record sample workload. Outputs are `build/results.json` and `build/summary.json`. Local Python and test commands are in `README.md`; no GUI or audio interface is implemented.

## 4. System Architecture & Technical Approach

`src/voiceguard/auditor.py` validates call/event envelopes and implements VG-001–VG-005; `cli.py` processes JSONL, records row errors, times work, and writes JSON. `config/policies.json` controls enabled policies and PII-inspected speakers. Python standard-library data structures index event IDs and tool results. Consent requires the latest prior verified trusted decision for the exact protected action; tool claims require a matching earlier call and successful result; risk handoffs are linked by event ID.

## 5. Invariants, Concurrency & Edge Conditions

The suite checks exact-scope consent, revocation, untrusted evidence, false or premature success claims, PII redaction, mandatory linked escalation, duplicate IDs, event ordering and call-time bounds, invalid references, duplicate call IDs, malformed rows, and continued batch processing. Missing consent evidence yields review. PII detection is heuristic. Processing is sequential and deterministic; there is no shared mutable cross-call state.

## 6. Empirical Benchmarks & Performance Metrics

On Python 3.14.3, Windows 11 build 26300, Intel64 Family 6 Model 142, 8 logical CPUs, `scripts/benchmark.py` ran 20 warm-ups and 1,000 measured batches at each size. Baseline: six synthetic examples; 10x: 60 repeated examples with unique call IDs. For 6 records: batch latency p50/p95/p99 was 3.632/4.508/5.899 ms and median throughput 1,652 records/s. For 60 records: 10.681/13.669/17.488 ms and 5,618 records/s. Timing includes input read/JSON parse, validation, policy evaluation, and results JSON writing; it excludes summary serialization and temporary-file setup. These are synthetic microbenchmark results, not production accuracy or a 100,000-call/day capacity claim. Docker was unavailable on the measurement host.

## 7. Trade-Off Analysis & Scalability Limits

The measured 10x run took 2.94x the median latency; fixed file and process overhead makes this tiny sample unsuitable for capacity extrapolation. At larger batches the exact limits are single-worker evaluation, whole-file `read_text().splitlines()`, accumulated result objects, and repeated event scans in integrity/reference checks. Next steps are streaming JSONL, per-call event indexes, and optional bounded workers with stable input-order output. Real workload profiles must be measured before claiming scale.

## 8. AI Assistance Audit Log

The initial implementation used Nemotron 3.5 Lightning through OpenCode; OpenAI GPT-6 assistance supported this review and revision. The earlier generated policy loader did not parse nested YAML, and the CLI discarded the policy argument, allowing an empty policy set to return `PASS`. The diagnosis and correction, plus the earlier PII-regex escaping issue, are recorded in `AI_ASSISTANCE_LOG.md`.
