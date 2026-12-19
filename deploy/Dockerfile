# Resolved from the official python:3.14-slim image on 2026-11-07.
FROM python@sha256:af8a5aa14780025dbfbcfbc81bd8a91ebd87711dd5b0f48ed71090949dd7cb1d
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /opt/bridge
COPY requirements-mcp.lock ./requirements-mcp.lock
RUN python -m pip install --isolated --index-url https://pypi.org/simple --no-cache-dir --disable-pip-version-check -r requirements-mcp.lock \
    && python -c "from zoneinfo import ZoneInfo; ZoneInfo('UTC'); ZoneInfo('Europe/Moscow'); from mcp import Client"
COPY --chmod=644 machine-bridge.pyz ./machine-bridge.pyz
USER 10001:10001
ENTRYPOINT ["python", "-I", "/opt/bridge/machine-bridge.pyz"]
