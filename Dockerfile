# ── Build stage ───────────────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

WORKDIR /build
COPY pyproject.toml .
COPY src/ src/

RUN pip install --no-cache-dir build && \
    python -m build --wheel --no-isolation && \
    pip install --no-cache-dir dist/*.whl

# ── Runtime stage ─────────────────────────────────────────────────────────────
FROM python:3.12-slim AS runtime

LABEL org.opencontainers.image.title="koda"
LABEL org.opencontainers.image.description="AI-powered developer toolkit API"
LABEL org.opencontainers.image.version="0.1.0"

# Non-root user
RUN useradd -m -u 1000 koda

WORKDIR /app

# Install runtime deps
RUN pip install --no-cache-dir \
    fastapi uvicorn[standard] \
    anthropic openai \
    prometheus-client \
    flask schedule \
    sqlalchemy \
    rich click

COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin/koda /usr/local/bin/koda

# Data volumes
RUN mkdir -p /data/store /data/cache /data/backups && \
    chown -R koda:koda /data /app

ENV KODA_BACKEND=anthropic \
    KODA_STORE_PATH=/data/store/koda.db \
    KODA_CACHE_DIR=/data/cache \
    PYTHONUNBUFFERED=1

USER koda

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"

CMD ["koda", "api", "serve", "--host", "0.0.0.0", "--port", "8000"]
