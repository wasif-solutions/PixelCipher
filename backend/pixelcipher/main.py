"""FastAPI application entry point for standalone or integrated PixelCipher deployment."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from pixelcipher.core.config import get_settings
from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.core.logging import configure_logging
from pixelcipher.models.database import Base, get_engine
from pixelcipher.routers import pixelcipher_router


def create_app() -> FastAPI:
    """Construct and configure the PixelCipher FastAPI application."""
    settings = get_settings()
    logger = configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        logger.info("Starting %s v%s (%s)", settings.app_name, settings.app_version, settings.app_env)
        # Ensure tables exist in local SQLite dev/test; PostgreSQL uses Alembic migrations
        if settings.database_url.startswith("sqlite"):
            Base.metadata.create_all(bind=get_engine(settings.database_url))
        yield
        logger.info("Shutting down %s", settings.app_name)

    app = FastAPI(
        title="PixelCipher API",
        description=(
            "AES-256-GCM Image Encryption and Visual Cryptography Analyzer "
            "(CSC-252 Information Security Project)."
        ),
        version=settings.app_version,
        docs_url="/api/v1/pixelcipher/docs",
        redoc_url="/api/v1/pixelcipher/redoc",
        openapi_url="/api/v1/pixelcipher/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.exception_handler(PixelCipherError)
    async def pixelcipher_error_handler(_request: Request, exc: PixelCipherError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "status": "error",
                "error": {
                    "code": exc.code,
                    "message": exc.message,
                    "details": exc.details,
                },
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        field_errors = [
            {
                "field": ".".join(str(loc) for loc in err.get("loc", [])),
                "message": err.get("msg", "Invalid value"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "status": "error",
                "error": {
                    "code": "validation_error",
                    "message": "Invalid request parameters.",
                    "details": field_errors,
                },
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(_request: Request, exc: Exception) -> JSONResponse:
        logger.error("Unhandled internal error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "status": "error",
                "error": {
                    "code": "internal_server_error",
                    "message": "An internal error occurred. Please try again.",
                    "details": None,
                },
            },
        )

    app.include_router(pixelcipher_router)
    return app


app = create_app()
