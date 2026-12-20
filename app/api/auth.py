from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.core.security import create_access_token, verify_password
from app.models.user import User
from app.schemas.auth import LoginRequest

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(
        select(User).where(
            or_(
                User.username == payload.username,
                User.email == payload.username,
            )
        )
    )

    if (
        user is None
        or not user.is_active
        or not verify_password(payload.password, user.hashed_password)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Kullanıcı adı veya parola hatalı.",
        )

    token = create_access_token(user.id, user.username, user.role)

    return {
        "code": 0,
        "data": {
            "accessToken": token,
        },
    }


@router.post("/logout")
def logout():
    return {"code": 0, "data": True}


@router.get("/codes")
def get_access_codes(user: User = Depends(get_current_user)):
    role_codes = {
        "super_admin": [
            "API_KEYS_READ", "API_KEYS_WRITE",
            "USERS_READ", "USERS_WRITE",
            "MONITORING_READ", "AUDIT_READ",
            "SETTINGS_WRITE",
        ],
        "admin": [
            "API_KEYS_READ", "API_KEYS_WRITE",
            "USERS_READ", "MONITORING_READ", "AUDIT_READ",
        ],
        "developer": [
            "API_KEYS_READ", "MONITORING_READ",
        ],
        "viewer": [
            "API_KEYS_READ", "MONITORING_READ",
        ],
    }
    return {
        "code": 0,
        "data": role_codes.get(user.role, []),
    }
