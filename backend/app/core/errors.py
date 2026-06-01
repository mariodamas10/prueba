"""Excepciones de dominio y traducción a respuestas HTTP."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


class EntityNotFoundError(Exception):
    """Error de dominio para recursos inexistentes en repositorios."""

    def __init__(self, entity: str, identifier: str) -> None:
        self.entity = entity
        self.identifier = identifier
        super().__init__(f"{entity} not found: {identifier}")


def register_exception_handlers(app: FastAPI) -> None:
    """Registra manejadores HTTP comunes de la aplicación."""
    @app.exception_handler(EntityNotFoundError)
    async def entity_not_found_handler(
        _request: Request,
        exc: EntityNotFoundError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=404,
            content={
                "detail": f"{exc.entity} not found",
                "identifier": exc.identifier,
            },
        )
