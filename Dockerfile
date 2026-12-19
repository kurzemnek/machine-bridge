FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml requirements-mcp.lock ./
COPY src ./src

RUN pip install --no-cache-dir -e ".[mcp]" \
    && machine-bridge demo --state /tmp/mb-demo \
    && cp /tmp/mb-demo/analytics/demo.sqlite3 /app/demo.sqlite3 \
    && rm -rf /tmp/mb-demo \
    && chmod 0444 /app/demo.sqlite3

ENTRYPOINT ["machine-bridge", "mcp"]
CMD ["--database", "/app/demo.sqlite3"]
