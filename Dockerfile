# SecureVault API - Hardened Production Dockerfile (Phase 10)
FROM python:3.12-slim

# Prevent .pyc files and buffer stdout/stderr for real-time container/cloud logs
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Create a dedicated non-root user & group (least privilege inside the container)
RUN groupadd --gid 10001 appgroup \
    && useradd --uid 10001 --gid appgroup --shell /usr/sbin/nologin --create-home appuser

# Install dependencies first for optimal Docker layer caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy only application source code (secrets excluded by .dockerignore)
COPY --chown=appuser:appgroup app ./app

# Switch from root to unprivileged appuser
USER appuser

EXPOSE 8000

# Container health check using Python stdlib (no extra curl package required)
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

# Run FastAPI with Uvicorn (--no-server-header reduces server fingerprinting)
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
