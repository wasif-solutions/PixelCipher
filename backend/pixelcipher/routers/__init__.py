"""Self-contained FastAPI router package mountable in the Namal InfoSec Suite (FR-10.4)."""

from fastapi import APIRouter

from pixelcipher.routers import analysis, auth, crypto, health, history

pixelcipher_router = APIRouter(prefix="/api/v1/pixelcipher")
pixelcipher_router.include_router(health.router)
pixelcipher_router.include_router(auth.router)
pixelcipher_router.include_router(crypto.router)
pixelcipher_router.include_router(analysis.router)
pixelcipher_router.include_router(history.router)

__all__ = ["pixelcipher_router"]
