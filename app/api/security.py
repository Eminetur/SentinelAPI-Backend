from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.database import get_db
from app.models.security_event import SecurityEvent
from app.models.user import User

router = APIRouter(prefix="/security", tags=["Security"])

ALLOWED_ROLES = {"super_admin", "admin"}


@router.get("/events")
def list_security_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    event_type: str | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.role not in ALLOWED_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bu işlem için yönetici yetkisi gerekiyor.",
        )

    query = select(SecurityEvent)

    if event_type:
        query = query.where(
            SecurityEvent.event_type == event_type
        )

    total = db.scalar(
        select(func.count()).select_from(query.subquery())
    ) or 0

    events = db.scalars(
        query
        .order_by(desc(SecurityEvent.created_at))
        .offset((page - 1) * page_size)
        .limit(page_size)
    ).all()

    return {
        "code": 0,
        "data": {
            "items": [
                {
                    "id": event.id,
                    "event_type": event.event_type,
                    "ip_address": event.ip_address,
                    "path": event.path,
                    "method": event.method,
                    "api_key_id": event.api_key_id,
                    "details": event.details,
                    "created_at": event.created_at,
                }
                for event in events
            ],
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": (total + page_size - 1) // page_size,
        },
    }
