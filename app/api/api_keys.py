import hashlib
import secrets
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.api_key import ApiKey
from app.models.user import User
from app.schemas.api_key import ApiKeyCreate

router = APIRouter(prefix="/api-keys", tags=["API Keys"])

READ_ROLES = {"super_admin", "admin", "developer", "viewer"}
WRITE_ROLES = {"super_admin", "admin"}


def require_role(user: User, allowed: set[str]):
    if user.role not in allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bu işlem için yetkiniz bulunmuyor.",
        )


def key_status(api_key: ApiKey) -> str:
    now = datetime.now(timezone.utc)
    if api_key.revoked_at:
        return "revoked"
    if api_key.expires_at:
        expiry = api_key.expires_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry <= now:
            return "expired"
    return "active"


def serialize_key(api_key: ApiKey) -> dict:
    return {
        "id": api_key.id,
        "name": api_key.name,
        "key_prefix": api_key.key_prefix,
        "last_four": api_key.last_four,
        "created_by": api_key.created_by,
        "created_at": api_key.created_at,
        "expires_at": api_key.expires_at,
        "revoked_at": api_key.revoked_at,
        "last_used_at": api_key.last_used_at,
        "status": key_status(api_key),
    }


def create_secret() -> tuple[str, str]:
    raw_key = f"sk_live_{secrets.token_urlsafe(32)}"
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return raw_key, digest


@router.get("")
def list_api_keys(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_role(current_user, READ_ROLES)
    keys = db.scalars(
        select(ApiKey).order_by(ApiKey.created_at.desc())
    ).all()
    return {"code": 0, "data": [serialize_key(key) for key in keys]}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: ApiKeyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_role(current_user, WRITE_ROLES)

    if payload.expires_at:
        expiry = payload.expires_at
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if expiry <= datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail="Son kullanma tarihi gelecekte olmalı.")

    raw_key, digest = create_secret()
    api_key = ApiKey(
        name=payload.name.strip(),
        key_hash=digest,
        key_prefix=raw_key[:15],
        last_four=raw_key[-4:],
        created_by=current_user.id,
        expires_at=payload.expires_at,
    )
    db.add(api_key)
    db.commit()
    db.refresh(api_key)

    return {
        "code": 0,
        "data": {
            **serialize_key(api_key),
            "secret": raw_key,
            "warning": "Bu anahtar yalnızca şimdi gösterilir. Güvenli bir yerde saklayın.",
        },
    }


@router.delete("/{key_id}")
def revoke_api_key(
    key_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_role(current_user, WRITE_ROLES)
    api_key = db.get(ApiKey, key_id)
    if api_key is None:
        raise HTTPException(status_code=404, detail="API anahtarı bulunamadı.")
    if api_key.revoked_at is None:
        api_key.revoked_at = datetime.now(timezone.utc)
        db.commit()
    return {"code": 0, "data": serialize_key(api_key)}


@router.post("/{key_id}/rotate")
def rotate_api_key(
    key_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_role(current_user, WRITE_ROLES)
    old_key = db.get(ApiKey, key_id)
    if old_key is None:
        raise HTTPException(status_code=404, detail="API anahtarı bulunamadı.")
    if key_status(old_key) != "active":
        raise HTTPException(status_code=400, detail="Yalnızca aktif anahtarlar yenilenebilir.")

    raw_key, digest = create_secret()
    old_key.revoked_at = datetime.now(timezone.utc)

    new_key = ApiKey(
        name=old_key.name,
        key_hash=digest,
        key_prefix=raw_key[:15],
        last_four=raw_key[-4:],
        created_by=current_user.id,
        expires_at=old_key.expires_at,
    )
    db.add(new_key)
    db.commit()
    db.refresh(new_key)

    return {
        "code": 0,
        "data": {
            **serialize_key(new_key),
            "secret": raw_key,
            "warning": "Yeni anahtar yalnızca şimdi gösterilir. Eski anahtar iptal edildi.",
        },
    }
