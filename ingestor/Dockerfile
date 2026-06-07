ARG PYTHON_IMAGE=python:3.11-slim
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONPATH=/app/src

WORKDIR /app

COPY requirements.txt.lock ./requirements.txt

ARG PIP_INDEX_URL
ARG PIP_TRUSTED_HOST
RUN if [ -n "${PIP_INDEX_URL}" ]; then \
        if [ -n "${PIP_TRUSTED_HOST}" ]; then \
          pip install --no-cache-dir \
            --index-url "${PIP_INDEX_URL}" \
            --trusted-host "${PIP_TRUSTED_HOST}" \
            -r requirements.txt; \
        else \
          pip install --no-cache-dir \
            --index-url "${PIP_INDEX_URL}" \
            -r requirements.txt; \
        fi; \
    else \
        pip install --no-cache-dir -r requirements.txt; \
    fi

COPY src ./src
COPY bin/run-devsecops-ingest.sh /app/bin/run-devsecops-ingest.sh

RUN groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
    && chmod 0555 /app/bin/run-devsecops-ingest.sh

USER 10001:10001

ENTRYPOINT ["python", "-m", "ingestor.cli"]
