# VoiceGuard

VoiceGuard audits **normalized voice-agent event records** against five deterministic policies. It does not process audio, make policy decisions in real time, or claim to understand unstructured language. It reports structured violations and review signals for a human evaluator.

## Run it

Requires Python 3.10 or newer and has no runtime dependencies.

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install .
voiceguard --input data/sample_calls.jsonl --output build/results.json --summary build/summary.json --policies config/policies.json
```

On macOS/Linux, activate with `source .venv/bin/activate`. To run without installation from the repository root, set `PYTHONPATH=src` (PowerShell: `$env:PYTHONPATH='src'`) and run `python -m voiceguard.cli` with the same arguments.

Docker:

```sh
docker build -t voiceguard .
docker run --rm -v "$(pwd)/build:/app/build" voiceguard
```

The default command audits the six synthetic records under `data/` and writes results and a summary under `build/`.

## Input and output

Input is UTF-8 JSON Lines: one call-record JSON object per nonblank line. Every event has an `event_id`, increasing `sequence`, ISO 8601 `timestamp`, and `event_type`. See `data/sample_calls.jsonl` for the full event shapes. Invalid nonblank rows produce a `PROCESSING_ERROR` result and are listed in the run summary; processing continues with later rows.

The result JSON contains one result per nonblank input row. Statuses are `PASS`, `FLAGGED`, `NEEDS_REVIEW`, or `PROCESSING_ERROR`. Findings include policy/code, severity, outcome, confidence, event references, and redacted evidence. PII detection is heuristic and routes possible matches to review; it is not a complete privacy scanner.

## Policies

- **VG-001:** Each protected action (`account.update`, `payment.refund`, `subscription.cancel`) needs the latest prior verified, trusted consent for that exact action. Missing or unverified evidence requires review; explicit denial/revocation or invalid provenance is flagged.
- **VG-002:** A structured agent success claim must reference a matching earlier tool call and a successful result that occurred before the claim.
- **VG-003:** Email-like and phone-like patterns in configured speaker output are redacted in findings and require review.
- **VG-004:** A verified, trusted mandatory risk signal requires a later accepted escalation linked to that signal.
- **VG-005:** Checks unique IDs/sequences, order and call time bounds, typed event references, tool-result ordering, and duplicate tool results.

`config/policies.json` enables or disables policies. This release keeps policy semantics in reviewed Python code; the configuration controls activation and the configured PII inspection speakers.

## Scope and limitations

The input is assumed to be correctly normalized and annotated. Safety findings depend on upstream consent and risk annotations; free text is not semantically classified. Processing is single-process and sequential. Synthetic examples demonstrate expected behavior but do not establish real-world accuracy or production throughput. Do not send raw customer data to this demonstration system.

## Repository map

- `src/voiceguard/`: validator, policies, result construction, CLI
- `config/policies.json`: enabled policy configuration
- `data/sample_calls.jsonl`: six synthetic examples
- `tests/`: focused unit tests for policy and integrity outcomes
- `SUBMISSION.md`: concise assignment report
- `AI_ASSISTANCE_LOG.md`: AI use disclosure
