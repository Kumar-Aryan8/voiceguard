# VoiceGuard

VoiceGuard audits **normalized voice-agent event records** against five deterministic policies. It does not process audio, make policy decisions in real time, or claim to understand unstructured language. It reports structured violations and review signals for a human evaluator.

## Run it

The project has no runtime dependencies. The single-command evaluation routine uses Docker.

```powershell
run.bat
```

It builds the pinned container, audits the six bundled sample records, and writes `build/results.json` and `build/summary.json`. It completes the container build and execution as one command. Docker Desktop must be running.

The image pins Python 3.14.10 to the Linux/AMD64 image digest in `Dockerfile`; the build backend is pinned to setuptools 84.2.1. The application itself uses only the Python standard library.

For local development without Docker, Python 3.10 or newer is required:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install .
voiceguard --input data/sample_calls.jsonl --output build/results.json --summary build/summary.json --policies config/policies.json
```

On macOS/Linux, activate with `source .venv/bin/activate`. To run without installation from the repository root, set `PYTHONPATH=src` (PowerShell: `$env:PYTHONPATH='src'`) and run `python -m voiceguard.cli` with the same arguments.

To build and run Docker manually:

```sh
docker build -t voiceguard .
docker run --rm -v "$(pwd)/build:/app/build" voiceguard
```

Run the invariant tests with `run_test.bat` on Windows or `python -m unittest discover -s tests -v` after setting `PYTHONPATH=src`. Reproduce the 1x and 10x synthetic microbenchmarks with `python scripts/benchmark.py`.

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
- `scripts/benchmark.py`: repeated 1x / 10x synthetic batch microbenchmark
- `SUBMISSION.md`: concise assignment report
- `AI_ASSISTANCE_LOG.md`: AI use disclosure
