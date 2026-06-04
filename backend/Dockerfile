FROM python:3.11-slim

# Variables de runtime para evitar bytecode persistente y forzar logs sin buffer en contenedor.
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Se copian primero metadatos y código de aplicación; la API no ejecuta migraciones en build.
COPY pyproject.toml README.md ./
COPY app ./app

# Dependencias del sistema requeridas por WeasyPrint para generar reportes PDF.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        fonts-dejavu-core \
        libharfbuzz-subset0 \
        libpango-1.0-0 \
        libpangoft2-1.0-0 \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir .

EXPOSE 8000

# Proceso único de API. La configuración sensible se inyecta por variables de entorno.
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
