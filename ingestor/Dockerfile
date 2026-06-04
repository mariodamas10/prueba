# Ingestor – offline-ready image.
# Base image must already exist in the internal registry (see scripts/cache-docker-images.sh).
# pip installs are served by the internal PyPI mirror; no outbound internet is required.

ARG REGISTRY=registry.internal:5000
FROM ${REGISTRY}/python:3.12-slim

ARG PIP_INDEX_URL=http://pypi.internal/simple/
ARG PIP_TRUSTED_HOST=pypi.internal

WORKDIR /app

# Copy pre-resolved lockfile first so Docker layer cache is reused when code changes.
COPY requirements.txt.lock ./requirements.txt

# Install from internal mirror only – internet is blocked at network level.
RUN pip install --no-cache-dir \
      --index-url "${PIP_INDEX_URL}" \
      --trusted-host "${PIP_TRUSTED_HOST}" \
      -r requirements.txt

COPY pyproject.toml .
COPY src/ ./src/

# Instalación del paquete local sin resolver dependencias externas en esta fase.
RUN pip install --no-deps --no-index .

# Punto de entrada del servicio de ingesta; los parámetros reales se suministran en runtime.
CMD ["python", "-m", "src.main"]
