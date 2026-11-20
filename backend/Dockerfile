# =============================================================================
# Stage 1: Builder — install all Python dependencies
# =============================================================================
FROM python:3.12-slim AS builder

WORKDIR /build

# System deps needed for asyncpg compilation
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Create isolated virtual environment
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Optional extra CA certificates (e.g. the root of an antivirus/corporate TLS-inspection proxy
# that re-signs https traffic). Drop *.crt files into backend/certs/ (see the README there).
# Without them the build behaves exactly as before; TLS verification is never disabled.
COPY backend/certs/ /usr/local/share/ca-certificates/extra/
RUN if ls /usr/local/share/ca-certificates/extra/*.crt >/dev/null 2>&1; then         apt-get update && apt-get install -y --no-install-recommends ca-certificates         && update-ca-certificates && rm -rf /var/lib/apt/lists/*;     fi
ENV PIP_CERT=/etc/ssl/certs/ca-certificates.crt

# Install dependencies (copy requirements first for layer caching)
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --timeout 120 --retries 10 -r requirements.txt

# =============================================================================
# Stage 2: Runtime — lean production image
# =============================================================================
FROM python:3.12-slim AS runtime

# Production environment flags
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /app

# Install only runtime system libraries (not build tools)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy pre-built virtual environment from builder
COPY --from=builder /opt/venv /opt/venv

# Copy application source
COPY backend ./backend

# Create non-root user for security hardening
RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser
USER appuser

EXPOSE 8000

# Health check using the /health endpoint
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Production entrypoint with optimised worker settings
CMD ["uvicorn", "backend.app.main:app", \
     "--host", "0.0.0.0", \
     "--port", "8000", \
     "--workers", "1", \
     "--log-level", "info"]
