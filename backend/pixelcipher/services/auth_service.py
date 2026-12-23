"""User registration, PBKDF2 password hashing, and JWT bearer authentication (FR-9)."""

import base64
from datetime import datetime, timedelta, timezone
import hmac
import re
import secrets
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from pixelcipher.core.config import Settings, get_settings
from pixelcipher.core.exceptions import PixelCipherError
from pixelcipher.models.entities import User
from pixelcipher.services.audit_service import record_audit_event

USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{3,64}$")
MIN_PASSWORD_LENGTH = 10


def hash_password(password: str, iterations: int | None = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256 and a random 16-byte salt."""
    iters = iterations or get_settings().pbkdf2_iterations
    if iters < 600_000:
        raise ValueError("PBKDF2 iterations must be at least 600,000.")
    salt = secrets.token_bytes(16)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iters,
    )
    digest = kdf.derive(password.encode("utf-8"))
    salt_b64 = base64.b64encode(salt).decode("ascii")
    hash_b64 = base64.b64encode(digest).decode("ascii")
    return f"pbkdf2_sha256${iters}${salt_b64}${hash_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored PBKDF2 hash using constant-time comparison."""
    try:
        scheme, iters_str, salt_b64, expected_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        if iters < 600_000:
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"), validate=True)
        expected = base64.b64decode(expected_b64.encode("ascii"), validate=True)
    except Exception:
        return False

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=len(expected),
        salt=salt,
        iterations=iters,
    )
    derived = kdf.derive(password.encode("utf-8"))
    return hmac.compare_digest(derived, expected)


def validate_username_and_password(username: str, password: str) -> str:
    """Validate sign-up username format and password minimum length."""
    clean_username = username.strip()
    if not USERNAME_PATTERN.match(clean_username):
        raise PixelCipherError(
            message="Username must be 3-64 characters using letters, numbers, '.', '_', or '-'.",
            status_code=422,
            code="invalid_username",
        )
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PixelCipherError(
            message="Password must be at least 10 characters long.",
            status_code=422,
            code="weak_password",
        )
    return clean_username


def register_user(db: Session, username: str, password: str, settings: Settings | None = None) -> User:
    """Create a new User account with salted PBKDF2-HMAC-SHA256 password hash."""
    cfg = settings or get_settings()
    clean_username = validate_username_and_password(username, password)

    existing = db.scalar(select(User).where(User.username == clean_username))
    if existing is not None:
        record_audit_event(db, event_type="signup", outcome="conflict")
        raise PixelCipherError(
            message="This username is already in use.",
            status_code=409,
            code="username_taken",
        )

    user = User(
        username=clean_username,
        password_hash=hash_password(password, iterations=cfg.pbkdf2_iterations),
    )
    db.add(user)
    db.flush()
    record_audit_event(db, event_type="signup", outcome="success", user_id=user.id, commit=False)
    db.commit()
    db.refresh(user)
    return user


def create_access_token(user: User, settings: Settings | None = None) -> str:
    """Sign a time-limited JWT bearer token for the authenticated user."""
    cfg = settings or get_settings()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=cfg.jwt_expire_minutes)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, cfg.jwt_secret_key, algorithm=cfg.jwt_algorithm)


def authenticate_user(
    db: Session, username: str, password: str, settings: Settings | None = None
) -> tuple[User, str]:
    """Authenticate credentials with generic failure response and audit logging."""
    clean_username = username.strip()
    user = db.scalar(select(User).where(User.username == clean_username))

    # Perform dummy PBKDF2 work when username does not exist to avoid timing user-enumeration
    if user is None:
        dummy_hash = hash_password("dummy-timing-guard-password", iterations=(settings or get_settings()).pbkdf2_iterations)
        verify_password(password, dummy_hash)
        record_audit_event(db, event_type="login_failure", outcome="invalid_credentials")
        raise PixelCipherError(
            message="Invalid username or password.",
            status_code=401,
            code="invalid_credentials",
        )

    if not verify_password(password, user.password_hash):
        record_audit_event(db, event_type="login_failure", outcome="invalid_credentials", user_id=user.id)
        raise PixelCipherError(
            message="Invalid username or password.",
            status_code=401,
            code="invalid_credentials",
        )

    token = create_access_token(user, settings=settings)
    record_audit_event(db, event_type="login_success", outcome="success", user_id=user.id)
    return user, token


def decode_access_token(token: str, settings: Settings | None = None) -> uuid.UUID:
    """Decode and validate a JWT bearer token and return the user UUID."""
    cfg = settings or get_settings()
    try:
        payload = jwt.decode(
            token,
            cfg.jwt_secret_key,
            algorithms=[cfg.jwt_algorithm],
            options={"require": ["sub", "exp", "iat"]},
        )
        return uuid.UUID(str(payload["sub"]))
    except Exception as exc:
        raise PixelCipherError(
            message="Authentication required.",
            status_code=401,
            code="authentication_required",
        ) from exc
