ARG PYTHON_IMAGE=python:3.11-slim
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        fonts-dejavu-core \
        libharfbuzz-subset0 \
        libpango-1.0-0 \
        libpangoft2-1.0-0 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 app \
    && useradd --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app

COPY pyproject.toml README.md ./
COPY app ./app

ARG PIP_INDEX_URL
ARG PIP_TRUSTED_HOST
RUN if [ -n "${PIP_INDEX_URL}" ]; then \
        if [ -n "${PIP_TRUSTED_HOST}" ]; then \
          pip install --no-cache-dir \
            --index-url "${PIP_INDEX_URL}" \
            --trusted-host "${PIP_TRUSTED_HOST}" \
            .; \
        else \
          pip install --no-cache-dir --index-url "${PIP_INDEX_URL}" .; \
        fi; \
    else \
        pip install --no-cache-dir .; \
    fi

USER 10001:10001

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
