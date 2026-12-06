FROM --platform=linux/amd64 python:3.14.10-slim-bookworm@sha256:59f6892d5620527923071f2ae8c374f90a9208728b70ff6e72e80d75ae2dc8ff
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config
COPY data ./data
RUN pip install --no-cache-dir .
CMD ["python", "-m", "voiceguard.cli", "--input", "data/sample_calls.jsonl", "--output", "build/results.json", "--summary", "build/summary.json", "--policies", "config/policies.json"]
