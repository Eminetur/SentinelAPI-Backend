from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.app_setting import AppSetting
from app.models.user import User

router = APIRouter(prefix="/settings", tags=["Settings"])

DEFAULTS = {
    "platform_name": ("SentinelAPI", "general"),
    "timezone": ("Europe/Istanbul", "general"),
    "ip_limit": ("60", "api"),
    "api_key_limit": ("120", "api"),
    "window_seconds": ("60", "api"),
}

READ_ROLES = {"super_admin", "admin"}


class SettingsUpdate(BaseModel):
    platform_name: str | None = Field(default=None, min_length=2, max_length=100)
    timezone: str | None = Field(default=None, min_length=2, max_length=100)
    ip_limit: int | None = Field(default=None, ge=1, le=100000)
    api_key_limit: int | None = Field(default=None, ge=1, le=100000)
    window_seconds: int | None = Field(default=None, ge=1, le=3600)


def require_reader(user: User):
    if user.role not in READ_ROLES:
        raise HTTPException(status_code=403, detail="Yönetici yetkisi gerekiyor.")


def require_super_admin(user: User):
    if user.role != "super_admin":
        raise HTTPException(
            status_code=403,
            detail="Bu işlem için super_admin yetkisi gerekiyor.",
        )


def get_all_settings(db: Session) -> dict:
    result = {
        key: {"value": value, "category": category}
        for key, (value, category) in DEFAULTS.items()
    }

    rows = db.scalars(select(AppSetting)).all()
    for row in rows:
        if row.key in result:
            result[row.key] = {
                "value": row.value,
                "category": row.category,
            }

    return result


@router.get("")
def read_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_reader(current_user)
    values = get_all_settings(db)

    return {
        "code": 0,
        "data": {
            "settings": {
                key: item["value"] for key, item in values.items()
            },
            "editable_by_current_user": current_user.role == "super_admin",
        },
    }


@router.patch("")
def update_settings(
    payload: SettingsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_super_admin(current_user)

    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=400, detail="Güncellenecek ayar bulunamadı.")

    for key, value in changes.items():
        if value is None:
            continue

        row = db.scalar(select(AppSetting).where(AppSetting.key == key))
        if row is None:
            row = AppSetting(
                key=key,
                value=str(value),
                category=DEFAULTS[key][1],
                updated_by=current_user.id,
            )
            db.add(row)
        else:
            row.value = str(value)
            row.updated_by = current_user.id
            row.updated_at = datetime.now(timezone.utc)

    db.commit()
    return {
        "code": 0,
        "message": "Settings updated successfully.",
        "data": {
            "settings": {
                key: item["value"] for key, item in get_all_settings(db).items()
            }
        },
    }
