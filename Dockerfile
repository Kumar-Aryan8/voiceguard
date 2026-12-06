FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY config ./config
COPY data ./data
RUN pip install --no-cache-dir .
CMD ["voiceguard", "--input", "data/sample_calls.jsonl", "--output", "build/results.json", "--summary", "build/summary.json", "--policies", "config/policies.json"]
