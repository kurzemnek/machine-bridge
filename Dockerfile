FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.kurzemnek/machine-bridge"
LABEL org.opencontainers.image.source="https://github.com/kurzemnek/machine-bridge"
LABEL org.opencontainers.image.description="Zero-PII self-hosted SQLite MCP gateway for Bitrix24, amoCRM, 1C, MoySklad, RetailCRM & GetCourse"
LABEL org.opencontainers.image.licenses="MIT"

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
