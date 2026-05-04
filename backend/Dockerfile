# Backend – offline-ready image.
# Base image must already exist in the internal registry (see scripts/cache-docker-images.sh).

ARG REGISTRY=registry.internal:5000
FROM ${REGISTRY}/python:3.12-slim

ARG PIP_INDEX_URL=http://pypi.internal/simple/
ARG PIP_TRUSTED_HOST=pypi.internal

WORKDIR /app

COPY requirements.txt.lock ./requirements.txt

RUN pip install --no-cache-dir \
      --index-url "${PIP_INDEX_URL}" \
      --trusted-host "${PIP_TRUSTED_HOST}" \
      -r requirements.txt

COPY pyproject.toml .
COPY src/ ./src/

RUN pip install --no-deps --no-index .

EXPOSE 8000
CMD ["python", "-m", "src.main"]
