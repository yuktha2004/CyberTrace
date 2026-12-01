
import os
from datetime import datetime, timedelta, timezone

import jwt
from pwdlib import PasswordHash


password_hash = PasswordHash.recommended()

JWT_SECRET_KEY = os.getenv("CYBERTRACE_JWT_SECRET")
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_MINUTES = 30


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    return password_hash.verify(password, hashed_password)


def create_access_token(user_id: int) -> str:
    if not JWT_SECRET_KEY:
        raise RuntimeError(
            "CYBERTRACE_JWT_SECRET environment variable is not configured"
        )

    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "iat": now,
        "exp": now + timedelta(minutes=ACCESS_TOKEN_MINUTES),
    }

    return jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict:
    if not JWT_SECRET_KEY:
        raise RuntimeError(
            "CYBERTRACE_JWT_SECRET environment variable is not configured"
        )

    return jwt.decode(
        token,
        JWT_SECRET_KEY,
        algorithms=[JWT_ALGORITHM],
        options={"require": ["sub", "iat", "exp"]},
    )

# CYBERTRACE PRODUCTION SECURITY V1

if os.getenv(
    "CYBERTRACE_ENV", "development"
).strip().lower() == "production":

    if (
        not JWT_SECRET_KEY
        or len(JWT_SECRET_KEY.encode("utf-8")) < 32
        or len(set(JWT_SECRET_KEY)) < 12
    ):
        raise RuntimeError(
            "Production requires a strong "
            "CYBERTRACE_JWT_SECRET of at least 32 bytes."
        )


_previous_verify_password = verify_password

def verify_password(password: str, hashed_password: str) -> bool:

    try:
        return _previous_verify_password(
            password, hashed_password
        )
    except Exception:
        # Invalid stored hashes must not expose internals.
        return False
