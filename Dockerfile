FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MCP_GATEWAY_PROFILE=store \
    MCP_GATEWAY_STATE_DIR=/data

WORKDIR /app

COPY pyproject.toml meta_gateway.py gateway.py public_demo.py sample_catalog.py ./
RUN pip install --no-cache-dir -e . \
    && useradd -m -u 10001 gateway \
    && mkdir -p /data \
    && chown -R gateway:gateway /data /app

USER gateway
EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz').read()"

CMD ["sh", "-c", "python meta_gateway.py serve-http --profile ${MCP_GATEWAY_PROFILE:-store} --host 0.0.0.0 --port 8080 --state-dir ${MCP_GATEWAY_STATE_DIR:-/data}"]
