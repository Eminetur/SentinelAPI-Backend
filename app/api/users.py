from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.core.security import hash_password
from app.models.user import User

router = APIRouter(prefix="/user", tags=["Users"])

ALLOWED_ROLES = {"super_admin", "admin", "developer", "viewer"}
READ_ROLES = {"super_admin", "admin"}


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    email: str = Field(min_length=3, max_length=255)
    full_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=10, max_length=256)
    role: Literal["admin", "developer", "viewer", "super_admin"] = "viewer"


class UserUpdate(BaseModel):
    email: str | None = Field(default=None, min_length=3, max_length=255)
    full_name: str | None = Field(default=None, min_length=2, max_length=160)
    role: Literal["admin", "developer", "viewer", "super_admin"] | None = None
    is_active: bool | None = None


def require_reader(user: User = Depends(get_current_user)) -> User:
    if user.role not in READ_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view users.",
        )
    return user


def require_super_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "super_admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only super administrators can manage users.",
        )
    return user


def serialize_user(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "is_active": user.is_active,
        "created_at": (
            user.created_at.isoformat()
            if user.created_at
            else None
        ),
    }


def protect_last_super_admin(
    db: Session,
    target: User,
    new_role: str | None = None,
    new_active: bool | None = None,
) -> None:
    will_lose_admin = (
        target.role == "super_admin"
        and target.is_active
        and (
            new_role is not None and new_role != "super_admin"
            or new_active is False
        )
    )

    if not will_lose_admin:
        return

    active_admins = db.scalar(
        select(func.count())
        .select_from(User)
        .where(
            User.role == "super_admin",
            User.is_active.is_(True),
        )
    ) or 0

    if active_admins <= 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The last active super administrator cannot be disabled or demoted.",
        )


@router.get("")
def list_users(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    search: str | None = Query(default=None, max_length=255),
    role: str | None = Query(default=None),
    account_status: str = Query(default="all", alias="status"),
    current_user: User = Depends(require_reader),
    db: Session = Depends(get_db),
):
    query = select(User)

    if search:
        term = f"%{search.strip()}%"
        query = query.where(
            or_(
                User.username.ilike(term),
                User.email.ilike(term),
                User.full_name.ilike(term),
            )
        )

    if role and role in ALLOWED_ROLES:
        query = query.where(User.role == role)

    if account_status == "active":
        query = query.where(User.is_active.is_(True))
    elif account_status == "inactive":
        query = query.where(User.is_active.is_(False))

    total = db.scalar(
        select(func.count()).select_from(query.subquery())
    ) or 0

    users = db.scalars(
        query.order_by(User.created_at.desc(), User.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return {
        "code": 0,
        "data": {
            "items": [serialize_user(user) for user in users],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size,
        },
    }


@router.post("", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreate,
    current_user: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    username = payload.username.strip()
    email = payload.email.strip().lower()

    existing = db.scalar(
        select(User).where(
            or_(
                User.username == username,
                User.email == email,
            )
        )
    )

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email is already in use.",
        )

    user = User(
        username=username,
        email=email,
        full_name=payload.full_name.strip(),
        hashed_password=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return {"code": 0, "data": serialize_user(user)}


@router.patch("/{user_id}")
def update_user(
    user_id: int,
    payload: UserUpdate,
    current_user: User = Depends(require_super_admin),
    db: Session = Depends(get_db),
):
    user = db.get(User, user_id)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    changes = payload.model_dump(exclude_unset=True)

    if not changes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No changes provided.",
        )

    if user.id == current_user.id and (
        "role" in changes or changes.get("is_active") is False
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You cannot change your own role or deactivate your own account.",
        )

    if "email" in changes:
        if changes["email"] is None:
            raise HTTPException(status_code=400, detail="Email cannot be empty.")

        changes["email"] = changes["email"].strip().lower()

        duplicate = db.scalar(
            select(User).where(
                User.email == changes["email"],
                User.id != user_id,
            )
        )
        if duplicate:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Email is already in use.",
            )

    if "full_name" in changes:
        if changes["full_name"] is None:
            raise HTTPException(status_code=400, detail="Full name cannot be empty.")
        changes["full_name"] = changes["full_name"].strip()

    if "role" in changes and changes["role"] is None:
        raise HTTPException(status_code=400, detail="Role cannot be empty.")

    protect_last_super_admin(
        db,
        user,
        new_role=changes.get("role"),
        new_active=changes.get("is_active"),
    )

    for field, value in changes.items():
        setattr(user, field, value)

    db.commit()
    db.refresh(user)

    return {"code": 0, "data": serialize_user(user)}


@router.get("/info")
def get_user_info(user: User = Depends(get_current_user)):
    return {
        "code": 0,
        "data": {
            "id": user.id,
            "username": user.username,
            "realName": user.full_name,
            "roles": [user.role],
            "homePath": "/dashboard/analytics",
        },
    }
