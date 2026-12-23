"""Authentication router: sign-up, login, and current user identity (FR-9)."""

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.rate_limit import rate_limiter
from pixelcipher.models.database import get_db
from pixelcipher.models.entities import User
from pixelcipher.routers.deps import get_client_ip, get_current_user
from pixelcipher.schemas.auth import LoginRequest, SignupRequest, TokenResponse, UserOut
from pixelcipher.schemas.common import ApiResponse
from pixelcipher.services.auth_service import authenticate_user, register_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/signup",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[UserOut],
)
def signup(
    payload: SignupRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[UserOut]:
    """Register a new PixelCipher User account."""
    rate_limiter.check_and_record(
        bucket="auth_signup",
        client_key=get_client_ip(request),
        max_requests=settings.rate_limit_auth_max,
        window_seconds=settings.rate_limit_auth_window,
    )
    user = register_user(db, payload.username, payload.password, settings=settings)
    return ApiResponse(data=UserOut.model_validate(user))


@router.post("/login", response_model=ApiResponse[TokenResponse])
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ApiResponse[TokenResponse]:
    """Authenticate credentials and issue a signed JWT bearer token."""
    rate_limiter.check_and_record(
        bucket="auth_login",
        client_key=get_client_ip(request),
        max_requests=settings.rate_limit_auth_max,
        window_seconds=settings.rate_limit_auth_window,
    )
    user, token = authenticate_user(db, payload.username, payload.password, settings=settings)
    return ApiResponse(
        data=TokenResponse(
            access_token=token,
            expires_in_minutes=settings.jwt_expire_minutes,
            user=UserOut.model_validate(user),
        )
    )


@router.get("/me", response_model=ApiResponse[UserOut])
def me(current_user: User = Depends(get_current_user)) -> ApiResponse[UserOut]:
    """Return profile information for the currently authenticated user."""
    return ApiResponse(data=UserOut.model_validate(current_user))
