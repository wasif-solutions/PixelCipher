"""FastAPI dependencies for authentication, settings, and client identification."""

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.models.database import get_db
from pixelcipher.models.entities import User
from pixelcipher.services.audit_service import record_audit_event
from pixelcipher.services.auth_service import decode_access_token

bearer_scheme = HTTPBearer(auto_error=False)


def get_client_ip(request: Request) -> str:
    """Resolve client IP address for rate-limiting buckets."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User:
    """Verify JWT bearer token and load the authenticated User (FR-9.4)."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise PixelCipherError(
            message="Authentication required.",
            status_code=401,
            code="authentication_required",
        )

    try:
        user_id = decode_access_token(credentials.credentials, settings=settings)
    except PixelCipherError:
        record_audit_event(db, event_type="access_denied", outcome="invalid_token")
        raise

    user = db.get(User, user_id)
    if user is None:
        record_audit_event(db, event_type="access_denied", outcome="unknown_user")
        raise PixelCipherError(
            message="Authentication required.",
            status_code=401,
            code="authentication_required",
        )
    return user
