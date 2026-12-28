import hashlib
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import jwt
import pytest

from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
)
from app.core.config import settings
from app.api.api_keys import (
    create_secret,
    key_status,
    require_role,
)


def test_password_hash_is_not_plain_text():
    password = "Sentinel-Test-Password-2026"
    hashed = hash_password(password)

    assert hashed != password
    assert verify_password(password, hashed)


def test_wrong_password_is_rejected():
    hashed = hash_password("Correct-Password")

    assert not verify_password("Wrong-Password", hashed)


def test_access_token_contains_user_claims():
    token = create_access_token(
        user_id=42,
        username="testuser",
        role="admin",
    )

    payload = decode_access_token(token)

    assert payload["sub"] == "42"
    assert payload["username"] == "testuser"
    assert payload["role"] == "admin"
    assert "exp" in payload


def test_invalid_token_is_rejected():
    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token("invalid.token.value")


def test_token_signed_with_wrong_secret_is_rejected():
    token = jwt.encode(
        {"sub": "1"},
        "incorrect-secret-that-is-at-least-32-bytes-long",
        algorithm="HS256",
    )

    with pytest.raises(jwt.InvalidTokenError):
        decode_access_token(token)


def test_api_key_secret_is_stored_as_sha256_hash():
    raw_key, digest = create_secret()

    assert raw_key.startswith("sk_live_")
    assert len(digest) == 64
    assert digest == hashlib.sha256(
        raw_key.encode("utf-8")
    ).hexdigest()
    assert raw_key != digest


def test_api_key_status_is_active():
    key = SimpleNamespace(
        revoked_at=None,
        expires_at=None,
    )

    assert key_status(key) == "active"


def test_revoked_api_key_status():
    key = SimpleNamespace(
        revoked_at=datetime.now(timezone.utc),
        expires_at=None,
    )

    assert key_status(key) == "revoked"


def test_expired_api_key_status():
    key = SimpleNamespace(
        revoked_at=None,
        expires_at=datetime.now(timezone.utc) - timedelta(days=1),
    )

    assert key_status(key) == "expired"


def test_future_expiration_keeps_key_active():
    key = SimpleNamespace(
        revoked_at=None,
        expires_at=datetime.now(timezone.utc) + timedelta(days=30),
    )

    assert key_status(key) == "active"


def test_super_admin_can_write_api_keys():
    user = SimpleNamespace(role="super_admin")

    require_role(user, {"super_admin", "admin"})


def test_admin_can_write_api_keys():
    user = SimpleNamespace(role="admin")

    require_role(user, {"super_admin", "admin"})


def test_developer_cannot_write_api_keys():
    from fastapi import HTTPException

    user = SimpleNamespace(role="developer")

    with pytest.raises(HTTPException) as exc:
        require_role(user, {"super_admin", "admin"})

    assert exc.value.status_code == 403


def test_viewer_cannot_write_api_keys():
    from fastapi import HTTPException

    user = SimpleNamespace(role="viewer")

    with pytest.raises(HTTPException) as exc:
        require_role(user, {"super_admin", "admin"})

    assert exc.value.status_code == 403


def test_cors_origins_are_parsed():
    original = settings.cors_origins

    try:
        settings.cors_origins = (
            "http://localhost:3000, http://localhost:5173"
        )

        assert settings.cors_origin_list == [
            "http://localhost:3000",
            "http://localhost:5173",
        ]
    finally:
        settings.cors_origins = original
