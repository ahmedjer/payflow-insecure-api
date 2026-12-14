# Stage 1: build Python dependencies
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

COPY requirements-runtime.txt .

RUN python -m venv /opt/venv \
    && /opt/venv/bin/python -m pip install \
       --no-cache-dir \
       -r requirements-runtime.txt \
    && /opt/venv/bin/python -m pip check \
    && /opt/venv/bin/python -m pip uninstall -y pip

# Stage 2: hardened runtime
FROM python:3.12-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PAYFLOW_DB_PATH=/tmp/payflow.db

WORKDIR /app

# Apply available security updates to vulnerable OS packages
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade \
       libc-bin \
       libc6 \
       libssl3t64 \
       openssl \
       openssl-provider-legacy \
       libzstd1 \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Dedicated unprivileged user
RUN groupadd --gid 10001 payflow \
    && useradd \
       --uid 10001 \
       --gid 10001 \
       --no-create-home \
       --shell /usr/sbin/nologin \
       payflow \
    && python -m pip uninstall -y pip \
    && rm -rf /root/.cache

# Copy runtime dependencies and application only
COPY --from=builder /opt/venv /opt/venv

COPY --chown=0:0 app/ /app/app/

# Allow non-root execution without allowing code modification
RUN find /app/app -type d -exec chmod 755 {} + \
    && find /app/app -type f -exec chmod 644 {} +

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).close()"]

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
