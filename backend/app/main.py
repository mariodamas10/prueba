"""Factoría principal de la API de visualización DevSecOps."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging


def create_app() -> FastAPI:
    """Construye y configura la aplicación FastAPI.

    Returns:
        Instancia FastAPI con CORS, manejadores de errores y rutas versionadas.

    Notes:
        La API se monta bajo `/api/v1` para mantener estabilidad de contrato con
        el frontend y permitir futuras versiones sin romper consumidores.
    """
    configure_logging()
    settings = get_settings()

    app = FastAPI(title=settings.api_title, version=settings.api_version)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )
    register_exception_handlers(app)
    app.include_router(api_router, prefix="/api/v1")
    return app


app = create_app()
