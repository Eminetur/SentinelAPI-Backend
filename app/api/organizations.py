import re
import unicodedata
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.organization import Organization
from app.models.user import User
from app.schemas.organization import OrganizationCreate, OrganizationUpdate

router = APIRouter(prefix="/organizations", tags=["Organizations"])

READ_ROLES = {"super_admin", "admin"}


def require_reader(user: User):
    if user.role not in READ_ROLES:
        raise HTTPException(status_code=403, detail="Yönetici yetkisi gerekiyor.")


def require_super_admin(user: User):
    if user.role != "super_admin":
        raise HTTPException(status_code=403, detail="Bu işlem için super_admin yetkisi gerekiyor.")


def make_slug(value: str) -> str:
    value = value.strip().lower()
    value = value.translate(str.maketrans({
        "ç": "c", "ğ": "g", "ı": "i", "ö": "o",
        "ş": "s", "ü": "u",
    }))
    value = unicodedata.normalize("NFKD", value)
    value = "".join(char for char in value if not unicodedata.combining(char))
    value = re.sub(r"[^a-z0-9]+", "-", value).strip("-")
    return value


def ensure_unique_slug(db: Session, slug: str, exclude_id: int | None = None):
    query = select(Organization).where(Organization.slug == slug)
    if exclude_id is not None:
        query = query.where(Organization.id != exclude_id)

    if db.scalar(query):
        raise HTTPException(status_code=409, detail="Bu slug zaten kullanılıyor.")


def serialize(item: Organization):
    return {
        "id": item.id,
        "name": item.name,
        "slug": item.slug,
        "description": item.description,
        "is_active": item.is_active,
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }


@router.get("")
def list_organizations(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    q: str | None = None,
    is_active: bool | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_reader(current_user)

    query = select(Organization)

    if q:
        search = f"%{q.strip()}%"
        query = query.where(
            or_(
                Organization.name.ilike(search),
                Organization.slug.ilike(search),
                Organization.description.ilike(search),
            )
        )

    if is_active is not None:
        query = query.where(Organization.is_active == is_active)

    total = db.scalar(
        select(func.count()).select_from(query.subquery())
    ) or 0

    items = db.scalars(
        query.order_by(Organization.created_at.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return {
        "code": 0,
        "data": {
            "items": [serialize(item) for item in items],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size,
        },
    }


@router.get("/{organization_id}")
def get_organization(
    organization_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_reader(current_user)

    item = db.get(Organization, organization_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Organizasyon bulunamadı.")

    return {"code": 0, "data": serialize(item)}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: OrganizationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_super_admin(current_user)

    slug = make_slug(payload.slug or payload.name)
    if len(slug) < 2:
        raise HTTPException(status_code=422, detail="Geçerli bir slug oluşturulamadı.")

    ensure_unique_slug(db, slug)

    item = Organization(
        name=payload.name.strip(),
        slug=slug,
        description=payload.description,
    )

    db.add(item)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Organizasyon kaydedilemedi; slug kullanımda olabilir.")

    db.refresh(item)
    return {"code": 0, "data": serialize(item)}


@router.patch("/{organization_id}")
def update_organization(
    organization_id: int,
    payload: OrganizationUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_super_admin(current_user)

    item = db.get(Organization, organization_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Organizasyon bulunamadı.")

    changes = payload.model_dump(exclude_unset=True)

    if "name" in changes and changes["name"] is not None:
        item.name = changes["name"].strip()

    if "slug" in changes and changes["slug"] is not None:
        slug = make_slug(changes["slug"])
        if len(slug) < 2:
            raise HTTPException(status_code=422, detail="Geçerli bir slug girin.")
        ensure_unique_slug(db, slug, exclude_id=item.id)
        item.slug = slug

    if "description" in changes:
        item.description = changes["description"]

    if "is_active" in changes and changes["is_active"] is not None:
        item.is_active = changes["is_active"]

    item.updated_at = datetime.now(timezone.utc)

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Organizasyon güncellenemedi.")

    db.refresh(item)
    return {"code": 0, "data": serialize(item)}


@router.delete("/{organization_id}")
def deactivate_organization(
    organization_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    require_super_admin(current_user)

    item = db.get(Organization, organization_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Organizasyon bulunamadı.")

    item.is_active = False
    item.updated_at = datetime.now(timezone.utc)
    db.commit()

    return {
        "code": 0,
        "message": "Organizasyon pasife alındı.",
        "data": serialize(item),
    }
